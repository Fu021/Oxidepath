//! Pattern parser, ported from regexp2 `syntax/parser.go`. Replacement patterns and the
//! ECMAScript and RE2 modes are omitted; the reference compiles rule and filter patterns
//! with `IgnoreCase` or no options, and those modes cannot be enabled inline.

use std::collections::{BTreeMap, HashMap};

use super::{
    EXPLICIT_CAPTURE, Error, IGNORE_CASE, IGNORE_PATTERN_WHITESPACE, MULTILINE, RIGHT_TO_LEFT,
    SINGLELINE,
    charclass::{CharSet, is_valid_category, is_word_char, to_lower},
    tree::{self, Node},
};

const DEBUG: u32 = 0x0080;
const ECMASCRIPT: u32 = 0x0100;
const UNICODE: u32 = 0x0400;

const MAX_VALUE_DIV10: i32 = i32::MAX / 10;
const MAX_VALUE_MOD10: i32 = i32::MAX % 10;

pub(super) struct Tree {
    pub(super) root: Node,
    pub(super) capnumlist: Option<Vec<i32>>,
    pub(super) capnames: HashMap<String, i32>,
    pub(super) captop: i32,
}

fn option_from_code(ch: u32) -> u32 {
    match char::from_u32(ch).map(|ch| ch.to_ascii_lowercase()) {
        Some('i') => IGNORE_CASE,
        Some('r') => RIGHT_TO_LEFT,
        Some('m') => MULTILINE,
        Some('n') => EXPLICIT_CAPTURE,
        Some('s') => SINGLELINE,
        Some('x') => IGNORE_PATTERN_WHITESPACE,
        Some('d') => DEBUG,
        Some('e') => ECMASCRIPT,
        Some('u') => UNICODE,
        _ => 0,
    }
}

const Q: u8 = 5;
const S: u8 = 4;
const Z: u8 = 3;
const X: u8 = 2;

#[rustfmt::skip]
const CATEGORY: [u8; 128] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, X, X, X, X, X, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    X, 0, 0, Z, S, 0, 0, 0, S, S, Q, Q, 0, 0, S, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, Q,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, S, S, 0, S, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, Q, S, 0, 0, 0,
];

fn category(ch: u32) -> u8 {
    CATEGORY.get(ch as usize).copied().unwrap_or(0)
}

fn is_space(ch: u32) -> bool {
    ch <= u32::from(' ') && category(ch) == X
}

fn is_special(ch: u32) -> bool {
    ch <= u32::from('|') && category(ch) >= S
}

fn is_stopper_x(ch: u32) -> bool {
    ch <= u32::from('|') && category(ch) >= X
}

fn is_quantifier(ch: u32) -> bool {
    ch <= u32::from('{') && category(ch) >= Q
}

fn is_only_top_option(option: u32) -> bool {
    option == RIGHT_TO_LEFT || option == ECMASCRIPT
}

const fn c(ch: char) -> u32 {
    ch as u32
}

type Result<T> = std::result::Result<T, Error>;

pub(super) struct Parser {
    pattern_raw: String,
    pattern: Vec<u32>,
    pos: usize,

    stack: Vec<(Node, Node, Node)>,
    group: Node,
    alternation: Node,
    concatenation: Node,
    unit: Option<Node>,

    autocap: i32,
    capcount: i32,
    captop: i32,
    caps: BTreeMap<i32, usize>,
    capnames: Option<HashMap<String, i32>>,
    capnumlist: Option<Vec<i32>>,
    capnamelist: Vec<String>,

    options: u32,
    options_stack: Vec<u32>,
    ignore_next_paren: bool,
}

pub(super) fn parse(pattern: &str, options: u32) -> Result<Tree> {
    let mut parser = Parser {
        pattern_raw: pattern.to_owned(),
        pattern: pattern.chars().map(u32::from).collect(),
        pos: 0,
        stack: Vec::new(),
        group: Node::new(tree::EMPTY, options),
        alternation: Node::new(tree::EMPTY, options),
        concatenation: Node::new(tree::EMPTY, options),
        unit: None,
        autocap: 0,
        capcount: 0,
        captop: 0,
        caps: BTreeMap::new(),
        capnames: None,
        capnumlist: None,
        capnamelist: Vec::new(),
        options,
        options_stack: Vec::new(),
        ignore_next_paren: false,
    };
    parser.count_captures()?;
    parser.reset(options);
    let root = parser.scan_regex()?;
    Ok(Tree {
        root,
        capnumlist: parser.capnumlist,
        capnames: parser.capnames.unwrap_or_default(),
        captop: parser.captop,
    })
}

impl Parser {
    fn error(&self, message: impl Into<String>) -> Error {
        Error {
            message: message.into(),
            pattern: self.pattern_raw.clone(),
        }
    }

    fn note_capture_slot(&mut self, i: i32, pos: usize) {
        if let std::collections::btree_map::Entry::Vacant(entry) = self.caps.entry(i) {
            entry.insert(pos);
            self.capcount += 1;
            if self.captop <= i {
                self.captop = if i == i32::MAX { i } else { i + 1 };
            }
        }
    }

    fn note_capture_name(&mut self, name: String, pos: usize) {
        let names = self.capnames.get_or_insert_with(HashMap::new);
        if !names.contains_key(&name) {
            names.insert(name.clone(), pos as i32);
            self.capnamelist.push(name);
        }
    }

    fn assign_name_slots(&mut self) {
        if self.capnames.is_some() {
            for name in self.capnamelist.clone() {
                while self.is_capture_slot(self.autocap) {
                    self.autocap += 1;
                }
                let names = self.capnames.as_mut().expect("names");
                let pos = names[&name];
                names.insert(name, self.autocap);
                self.note_capture_slot(self.autocap, pos as usize);
                self.autocap += 1;
            }
        }
        if self.capcount < self.captop {
            self.capnumlist = Some(self.caps.keys().copied().collect());
        }
        if self.capnames.is_some() || self.capnumlist.is_some() {
            let (old, mut next) = if let Some(names) = &self.capnames {
                let old = std::mem::take(&mut self.capnamelist);
                let next = names[&old[0]];
                (old, next)
            } else {
                self.capnames = Some(HashMap::new());
                self.capnamelist = Vec::new();
                (Vec::new(), -1)
            };
            let mut k = 0;
            for i in 0..self.capcount {
                let j = self.capnumlist.as_ref().map_or(i, |list| list[i as usize]);
                if next == j {
                    self.capnamelist.push(old[k].clone());
                    k += 1;
                    next = if k == old.len() {
                        -1
                    } else {
                        self.capnames.as_ref().expect("names")[&old[k]]
                    };
                } else {
                    let name = j.to_string();
                    self.capnamelist.push(name.clone());
                    self.capnames.as_mut().expect("names").insert(name, j);
                }
            }
        }
    }

    fn consume_autocap(&mut self) -> i32 {
        let value = self.autocap;
        self.autocap += 1;
        value
    }

    fn count_captures(&mut self) -> Result<()> {
        self.note_capture_slot(0, 0);
        self.autocap = 1;
        while self.chars_right() > 0 {
            let pos = self.pos;
            let ch = self.move_right_get_char();
            match ch {
                _ if ch == c('\\') && self.chars_right() > 0 => {
                    let _ = self.scan_backslash(true);
                }
                _ if ch == c('#') && self.use_option_x() => {
                    self.move_left();
                    let _ = self.scan_blank();
                }
                _ if ch == c('[') => {
                    let _ = self.scan_char_set(false, true);
                }
                _ if ch == c(')') && !self.options_stack.is_empty() => {
                    self.pop_options();
                }
                _ if ch == c('(') => {
                    if self.chars_right() >= 2
                        && self.right_char(1) == c('#')
                        && self.right_char(0) == c('?')
                    {
                        self.move_left();
                        let _ = self.scan_blank();
                    } else {
                        self.push_options();
                        if self.chars_right() > 0 && self.right_char(0) == c('?') {
                            self.move_right(1);
                            if self.chars_right() > 1
                                && (self.right_char(0) == c('<') || self.right_char(0) == c('\''))
                            {
                                self.move_right(1);
                                let ch = self.right_char(0);
                                if ch != c('0') && is_word_char(ch) {
                                    if (c('1')..=c('9')).contains(&ch) {
                                        let dec = self.scan_decimal()?;
                                        self.note_capture_slot(dec, pos);
                                    } else {
                                        let name = self.scan_capname();
                                        self.note_capture_name(name, pos);
                                    }
                                }
                            } else {
                                self.scan_options();
                                if self.chars_right() > 0 {
                                    if self.right_char(0) == c(')') {
                                        self.move_right(1);
                                        self.pop_keep_options();
                                    } else if self.right_char(0) == c('(') {
                                        self.ignore_next_paren = true;
                                        continue;
                                    }
                                }
                            }
                        } else if !self.use_option_n() && !self.ignore_next_paren {
                            let capture = self.consume_autocap();
                            self.note_capture_slot(capture, pos);
                        }
                    }
                    self.ignore_next_paren = false;
                }
                _ => {}
            }
        }
        self.assign_name_slots();
        Ok(())
    }

    fn reset(&mut self, options: u32) {
        self.pos = 0;
        self.autocap = 1;
        self.ignore_next_paren = false;
        self.options_stack.clear();
        self.options = options;
        self.stack.clear();
    }

    fn scan_regex(&mut self) -> Result<Node> {
        let mut ch;
        let mut is_quant = false;
        self.start_group(Node::with_mn(tree::CAPTURE, self.options, 0, -1));
        'outer: while self.chars_right() > 0 {
            let mut was_prev_quantifier = is_quant;
            is_quant = false;
            self.scan_blank()?;
            let start = self.pos;
            if self.use_option_x() {
                while self.chars_right() > 0 {
                    ch = self.right_char(0);
                    if !(!is_stopper_x(ch) || (ch == c('{') && !self.is_true_quantifier())) {
                        break;
                    }
                    self.move_right(1);
                }
            } else {
                while self.chars_right() > 0 {
                    ch = self.right_char(0);
                    if !(!is_special(ch) || ch == c('{') && !self.is_true_quantifier()) {
                        break;
                    }
                    self.move_right(1);
                }
            }
            let end = self.pos;
            self.scan_blank()?;
            if self.chars_right() == 0 {
                ch = c('!');
            } else {
                ch = self.right_char(0);
                if is_special(ch) {
                    is_quant = is_quantifier(ch);
                    self.move_right(1);
                } else {
                    ch = c(' ');
                }
            }
            if start < end {
                let mut unquantified = end - start;
                if is_quant {
                    unquantified -= 1;
                }
                was_prev_quantifier = false;
                if unquantified > 0 {
                    self.add_to_concatenate(start, unquantified);
                }
                if is_quant {
                    self.add_unit_one(self.pattern[end - 1]);
                }
            }
            match char::from_u32(ch).unwrap_or('\0') {
                '!' => break 'outer,
                ' ' => continue 'outer,
                '[' => {
                    let set = self.scan_char_set(self.use_option_i(), false)?;
                    self.unit = Some(Node::with_set(
                        tree::SET,
                        self.options,
                        set.expect("char set"),
                    ));
                }
                '(' => {
                    self.push_options();
                    match self.scan_group_open()? {
                        None => self.pop_keep_options(),
                        Some(grouper) => {
                            self.push_group();
                            self.start_group(grouper);
                        }
                    }
                    continue 'outer;
                }
                '|' => {
                    self.add_alternate();
                    continue 'outer;
                }
                ')' => {
                    if self.stack.is_empty() {
                        return Err(self.error("unexpected )"));
                    }
                    self.add_group()?;
                    self.pop_group()?;
                    self.pop_options();
                    if self.unit.is_none() {
                        continue 'outer;
                    }
                }
                '\\' => {
                    let node = self.scan_backslash(false)?;
                    self.unit = node;
                }
                '^' => {
                    let t = if self.use_option_m() {
                        tree::BOL
                    } else {
                        tree::BEGINNING
                    };
                    self.unit = Some(Node::new(t, self.options));
                }
                '$' => {
                    let t = if self.use_option_m() {
                        tree::EOL
                    } else {
                        tree::END_Z
                    };
                    self.unit = Some(Node::new(t, self.options));
                }
                '.' => {
                    self.unit = Some(if self.use_option_s() {
                        Node::with_set(tree::SET, self.options, CharSet::any())
                    } else {
                        self.unit_char(tree::NOTONE, c('\n'))
                    });
                }
                '{' | '*' | '+' | '?' => {
                    if self.unit.is_none() {
                        return Err(self.error(if was_prev_quantifier {
                            "invalid nested repetition operator"
                        } else {
                            "missing argument to repetition operator"
                        }));
                    }
                    self.move_left();
                }
                _ => return Err(self.error("regexp/syntax: internal error")),
            }
            self.scan_blank()?;
            if self.chars_right() > 0 {
                is_quant = self.is_true_quantifier();
            }
            if self.chars_right() == 0 || !is_quant {
                self.add_concatenate();
                continue 'outer;
            }
            ch = self.move_right_get_char();
            while self.unit.is_some() {
                let (min, max);
                match char::from_u32(ch).unwrap_or('\0') {
                    '*' => {
                        min = 0;
                        max = tree::INFINITE;
                    }
                    '?' => {
                        min = 0;
                        max = 1;
                    }
                    '+' => {
                        min = 1;
                        max = tree::INFINITE;
                    }
                    '{' => {
                        let start = self.pos;
                        min = self.scan_decimal()?;
                        let mut upper = min;
                        if start < self.pos
                            && self.chars_right() > 0
                            && self.right_char(0) == c(',')
                        {
                            self.move_right(1);
                            upper = if self.chars_right() == 0 || self.right_char(0) == c('}') {
                                tree::INFINITE
                            } else {
                                self.scan_decimal()?
                            };
                        }
                        if start == self.pos
                            || self.chars_right() == 0
                            || self.move_right_get_char() != c('}')
                        {
                            self.add_concatenate();
                            self.pos = start - 1;
                            continue 'outer;
                        }
                        max = upper;
                    }
                    _ => return Err(self.error("regexp/syntax: internal error")),
                }
                self.scan_blank()?;
                let lazy = if self.chars_right() == 0 || self.right_char(0) != c('?') {
                    false
                } else {
                    self.move_right(1);
                    true
                };
                if min > max {
                    return Err(self.error("invalid repeat count"));
                }
                let unit = self.unit.take().expect("unit");
                self.concatenation
                    .add_child(unit.make_quantifier(lazy, min, max));
            }
        }
        if !self.stack.is_empty() {
            return Err(self.error("missing closing )"));
        }
        self.add_group()?;
        Ok(self.unit.take().expect("root"))
    }

    fn scan_group_open(&mut self) -> Result<Option<Node>> {
        let mut close = c('>');
        let start = self.pos;
        if self.chars_right() == 0
            || self.right_char(0) != c('?')
            || (self.chars_right() > 1 && self.right_char(1) == c(')'))
        {
            if self.use_option_n() || self.ignore_next_paren {
                self.ignore_next_paren = false;
                return Ok(Some(Node::new(tree::GROUP, self.options)));
            }
            let capture = self.consume_autocap();
            return Ok(Some(Node::with_mn(
                tree::CAPTURE,
                self.options,
                capture,
                -1,
            )));
        }
        self.move_right(1);
        let unrecognized = |parser: &Self| {
            let text: String = parser.pattern[start..parser.pos]
                .iter()
                .filter_map(|&ch| char::from_u32(ch))
                .collect();
            parser.error(format!("unrecognized grouping construct: ({text}"))
        };
        if self.chars_right() == 0 {
            return Err(unrecognized(self));
        }
        let nt;
        let mut ch = self.move_right_get_char();
        match char::from_u32(ch).unwrap_or('\0') {
            ':' => nt = tree::GROUP,
            '=' => {
                self.options &= !RIGHT_TO_LEFT;
                nt = tree::REQUIRE;
            }
            '!' => {
                self.options &= !RIGHT_TO_LEFT;
                nt = tree::PREVENT;
            }
            '>' => nt = tree::GREEDY,
            '\'' | '<' => {
                if ch == c('\'') {
                    close = c('\'');
                }
                if self.chars_right() == 0 {
                    return Err(unrecognized(self));
                }
                ch = self.move_right_get_char();
                if ch == c('=') && close != c('\'') {
                    self.options |= RIGHT_TO_LEFT;
                    nt = tree::REQUIRE;
                } else if ch == c('!') && close != c('\'') {
                    self.options |= RIGHT_TO_LEFT;
                    nt = tree::PREVENT;
                } else if ch == c('=') || ch == c('!') {
                    return Err(unrecognized(self));
                } else {
                    self.move_left();
                    let mut capnum = -1;
                    let mut uncapnum = -1;
                    let mut proceed = false;
                    if (c('0')..=c('9')).contains(&ch) {
                        capnum = self.scan_decimal()?;
                        if !self.is_capture_slot(capnum) {
                            capnum = -1;
                        }
                        if self.chars_right() > 0
                            && !(self.right_char(0) == close || self.right_char(0) == c('-'))
                        {
                            return Err(self.invalid_group_name());
                        }
                        if capnum == 0 {
                            return Err(self.error("capture number cannot be zero"));
                        }
                    } else if is_word_char(ch) {
                        let name = self.scan_capname();
                        if self.is_capture_name(&name) {
                            capnum = self.capture_slot_from_name(&name);
                        }
                        if self.chars_right() > 0
                            && !(self.right_char(0) == close || self.right_char(0) == c('-'))
                        {
                            return Err(self.invalid_group_name());
                        }
                    } else if ch == c('-') {
                        proceed = true;
                    } else {
                        return Err(self.invalid_group_name());
                    }
                    if (capnum != -1 || proceed)
                        && self.chars_right() > 0
                        && self.right_char(0) == c('-')
                    {
                        self.move_right(1);
                        if self.chars_right() == 0 {
                            return Err(self.invalid_group_name());
                        }
                        let ch = self.right_char(0);
                        if (c('0')..=c('9')).contains(&ch) {
                            uncapnum = self.scan_decimal()?;
                            if !self.is_capture_slot(uncapnum) {
                                return Err(self.error(format!(
                                    "reference to undefined group number {uncapnum}"
                                )));
                            }
                            if self.chars_right() > 0 && self.right_char(0) != close {
                                return Err(self.invalid_group_name());
                            }
                        } else if is_word_char(ch) {
                            let name = self.scan_capname();
                            if !self.is_capture_name(&name) {
                                return Err(
                                    self.error(format!("reference to undefined group name {name}"))
                                );
                            }
                            uncapnum = self.capture_slot_from_name(&name);
                            if self.chars_right() > 0 && self.right_char(0) != close {
                                return Err(self.invalid_group_name());
                            }
                        } else {
                            return Err(self.invalid_group_name());
                        }
                    }
                    if (capnum != -1 || uncapnum != -1)
                        && self.chars_right() > 0
                        && self.move_right_get_char() == close
                    {
                        return Ok(Some(Node::with_mn(
                            tree::CAPTURE,
                            self.options,
                            capnum,
                            uncapnum,
                        )));
                    }
                    return Err(unrecognized(self));
                }
            }
            '(' => {
                let paren = self.pos;
                if self.chars_right() > 0 {
                    let ch = self.right_char(0);
                    if (c('0')..=c('9')).contains(&ch) {
                        let capnum = self.scan_decimal()?;
                        if self.chars_right() > 0 && self.move_right_get_char() == c(')') {
                            if self.is_capture_slot(capnum) {
                                return Ok(Some(Node::with_m(tree::TESTREF, self.options, capnum)));
                            }
                            return Err(
                                self.error(format!("(?({capnum}) ) reference to undefined group"))
                            );
                        }
                        return Err(self.error(format!("(?({capnum}) ) malformed")));
                    } else if is_word_char(ch) {
                        let name = self.scan_capname();
                        if self.is_capture_name(&name)
                            && self.chars_right() > 0
                            && self.move_right_get_char() == c(')')
                        {
                            let capnum = self.capture_slot_from_name(&name);
                            return Ok(Some(Node::with_m(tree::TESTREF, self.options, capnum)));
                        }
                    }
                }
                nt = tree::TESTGROUP;
                self.pos = paren - 1;
                self.ignore_next_paren = true;
                let right = self.chars_right();
                if right >= 3 && self.right_char(1) == c('?') {
                    let second = self.right_char(2);
                    if second == c('#') {
                        return Err(self.error("alternation conditions cannot be comments"));
                    }
                    if second == c('\'') {
                        return Err(
                            self.error("alternation conditions do not capture and cannot be named")
                        );
                    }
                    if right >= 4
                        && second == c('<')
                        && self.right_char(3) != c('!')
                        && self.right_char(3) != c('=')
                    {
                        return Err(
                            self.error("alternation conditions do not capture and cannot be named")
                        );
                    }
                }
            }
            _ => {
                self.move_left();
                nt = tree::GROUP;
                if self.group.t != tree::TESTGROUP {
                    self.scan_options();
                }
                if self.chars_right() == 0 {
                    return Err(unrecognized(self));
                }
                ch = self.move_right_get_char();
                if ch == c(')') {
                    return Ok(None);
                }
                if ch != c(':') {
                    return Err(unrecognized(self));
                }
            }
        }
        Ok(Some(Node::new(nt, self.options)))
    }

    fn invalid_group_name(&self) -> Error {
        self.error(
            "invalid group name: group names must begin with a word character and have a matching terminator",
        )
    }

    fn scan_backslash(&mut self, scan_only: bool) -> Result<Option<Node>> {
        if self.chars_right() == 0 {
            return Err(self.error("illegal \\ at end of pattern"));
        }
        let ch = self.right_char(0);
        let set =
            |parser: &Self, set: CharSet| Some(Node::with_set(tree::SET, parser.options, set));
        match char::from_u32(ch).unwrap_or('\0') {
            'b' | 'B' | 'A' | 'G' | 'Z' | 'z' => {
                self.move_right(1);
                let t = match char::from_u32(ch) {
                    Some('b') => tree::BOUNDARY,
                    Some('B') => tree::NONBOUNDARY,
                    Some('A') => tree::BEGINNING,
                    Some('G') => tree::START,
                    Some('Z') => tree::END_Z,
                    _ => tree::END,
                };
                Ok(Some(Node::new(t, self.options)))
            }
            'w' | 'W' => {
                self.move_right(1);
                Ok(set(self, CharSet::word(ch == c('W'))))
            }
            's' | 'S' => {
                self.move_right(1);
                Ok(set(self, CharSet::space(ch == c('S'))))
            }
            'd' | 'D' => {
                self.move_right(1);
                Ok(set(self, CharSet::digit(ch == c('D'))))
            }
            'p' | 'P' => {
                self.move_right(1);
                let property = self.parse_property()?;
                let mut class = CharSet::default();
                class.add_category(&property, ch != c('p'), self.use_option_i());
                if self.use_option_i() {
                    class.add_lowercase();
                }
                Ok(set(self, class))
            }
            _ => self.scan_basic_backslash(scan_only),
        }
    }

    fn scan_basic_backslash(&mut self, scan_only: bool) -> Result<Option<Node>> {
        if self.chars_right() == 0 {
            return Err(self.error("illegal \\ at end of pattern"));
        }
        let mut angled = false;
        let mut k = false;
        let mut close = 0;
        let backpos = self.pos;
        let mut ch = self.right_char(0);
        if ch == c('k') {
            if self.chars_right() >= 2 {
                self.move_right(1);
                ch = self.move_right_get_char();
                if ch == c('<') || ch == c('\'') {
                    angled = true;
                    close = if ch == c('\'') { c('\'') } else { c('>') };
                }
            }
            if !angled || self.chars_right() == 0 {
                return Err(self.error("malformed \\k<...> named back reference"));
            }
            ch = self.right_char(0);
            k = true;
        } else if (ch == c('<') || ch == c('\'')) && self.chars_right() > 1 {
            angled = true;
            close = if ch == c('\'') { c('\'') } else { c('>') };
            self.move_right(1);
            ch = self.right_char(0);
        }
        if angled && (c('0')..=c('9')).contains(&ch) {
            let capnum = self.scan_decimal()?;
            if self.chars_right() > 0 && self.move_right_get_char() == close {
                if self.is_capture_slot(capnum) {
                    return Ok(Some(Node::with_m(tree::REF, self.options, capnum)));
                }
                return Err(self.error(format!("reference to undefined group number {capnum}")));
            }
        } else if !angled && (c('1')..=c('9')).contains(&ch) {
            let capnum = self.scan_decimal()?;
            if scan_only {
                return Ok(None);
            }
            if self.is_capture_slot(capnum) {
                return Ok(Some(Node::with_m(tree::REF, self.options, capnum)));
            }
            if capnum <= 9 {
                return Err(self.error(format!("reference to undefined group number {capnum}")));
            }
        } else if angled {
            let name = self.scan_capname();
            if !name.is_empty() && self.chars_right() > 0 && self.move_right_get_char() == close {
                if scan_only {
                    return Ok(None);
                }
                if self.is_capture_name(&name) {
                    let capnum = self.capture_slot_from_name(&name);
                    return Ok(Some(Node::with_m(tree::REF, self.options, capnum)));
                }
                return Err(self.error(format!("reference to undefined group name {name}")));
            } else if k {
                return Err(self.error("malformed \\k<...> named back reference"));
            }
        }
        self.pos = backpos;
        let ch = self.scan_char_escape()?;
        if scan_only {
            return Ok(None);
        }
        Ok(Some(self.unit_char(tree::ONE, ch)))
    }

    fn parse_property(&mut self) -> Result<String> {
        let unknown = |parser: &Self, name: &str| {
            parser.error(format!(
                "unknown unicode category, script, or property '{name}'"
            ))
        };
        if self.chars_right() >= 1 && self.right_char(0) != c('{') {
            let ch = self.move_right_get_char();
            let name: String = char::from_u32(ch).into_iter().collect();
            if !is_valid_category(&name) {
                return Err(unknown(self, &name));
            }
            return Ok(name);
        }
        if self.chars_right() < 3 {
            return Err(self.error("incomplete \\p{X} character escape"));
        }
        if self.move_right_get_char() != c('{') {
            return Err(self.error("malformed \\p{X} character escape"));
        }
        let start = self.pos;
        while self.chars_right() > 0 {
            let ch = self.move_right_get_char();
            if !(is_word_char(ch) || ch == c('-')) {
                self.move_left();
                break;
            }
        }
        let name = self.text(start, self.pos);
        if self.chars_right() == 0 || self.move_right_get_char() != c('}') {
            return Err(self.error("incomplete \\p{X} character escape"));
        }
        if !is_valid_category(&name) {
            return Err(unknown(self, &name));
        }
        Ok(name)
    }

    fn scan_blank(&mut self) -> Result<()> {
        if self.use_option_x() {
            loop {
                while self.chars_right() > 0 && is_space(self.right_char(0)) {
                    self.move_right(1);
                }
                if self.chars_right() == 0 {
                    break;
                }
                if self.right_char(0) == c('#') {
                    while self.chars_right() > 0 && self.right_char(0) != c('\n') {
                        self.move_right(1);
                    }
                } else if self.chars_right() >= 3
                    && self.right_char(2) == c('#')
                    && self.right_char(1) == c('?')
                    && self.right_char(0) == c('(')
                {
                    self.skip_comment()?;
                } else {
                    break;
                }
            }
        } else {
            while self.chars_right() >= 3
                && self.right_char(2) == c('#')
                && self.right_char(1) == c('?')
                && self.right_char(0) == c('(')
            {
                self.skip_comment()?;
            }
        }
        Ok(())
    }

    fn skip_comment(&mut self) -> Result<()> {
        while self.chars_right() > 0 && self.right_char(0) != c(')') {
            self.move_right(1);
        }
        if self.chars_right() == 0 {
            return Err(self.error("unterminated comment"));
        }
        self.move_right(1);
        Ok(())
    }

    fn scan_capname(&mut self) -> String {
        let start = self.pos;
        while self.chars_right() > 0 {
            if !is_word_char(self.move_right_get_char()) {
                self.move_left();
                break;
            }
        }
        self.text(start, self.pos)
    }

    fn text(&self, start: usize, end: usize) -> String {
        self.pattern[start..end]
            .iter()
            .filter_map(|&ch| char::from_u32(ch))
            .collect()
    }

    fn scan_char_set(
        &mut self,
        case_insensitive: bool,
        scan_only: bool,
    ) -> Result<Option<CharSet>> {
        let mut ch;
        let mut ch_prev = 0;
        let mut in_range = false;
        let mut first_char = true;
        let mut closed = false;
        let mut class = CharSet::default();
        if self.chars_right() > 0 && self.right_char(0) == c('^') {
            self.move_right(1);
            class.negate = true;
        }
        while self.chars_right() > 0 {
            let mut translated = false;
            ch = self.move_right_get_char();
            if ch == c(']') {
                if !first_char {
                    closed = true;
                    break;
                }
            } else if ch == c('\\') && self.chars_right() > 0 {
                ch = self.move_right_get_char();
                match char::from_u32(ch).unwrap_or('\0') {
                    'D' | 'd' | 'S' | 's' | 'W' | 'w' => {
                        if !scan_only {
                            if in_range {
                                return Err(self.bad_class_in_range(ch));
                            }
                            let negate = ch.is_ascii_uppercase_u32();
                            match char::from_u32(ch).map(|ch| ch.to_ascii_lowercase()) {
                                Some('d') => class.add_digit(negate),
                                Some('s') => class.add_space(negate),
                                _ => class.add_word(negate),
                            }
                        }
                        first_char = false;
                        continue;
                    }
                    'p' | 'P' => {
                        if !scan_only {
                            if in_range {
                                return Err(self.bad_class_in_range(ch));
                            }
                            let property = self.parse_property()?;
                            class.add_category(&property, ch != c('p'), case_insensitive);
                        } else {
                            let _ = self.parse_property();
                        }
                        first_char = false;
                        continue;
                    }
                    '-' => {
                        if !scan_only {
                            class.add_range(ch, ch);
                        }
                        first_char = false;
                        continue;
                    }
                    _ => {
                        self.move_left();
                        ch = self.scan_char_escape()?;
                        translated = true;
                    }
                }
            } else if ch == c('[')
                && self.chars_right() > 0
                && self.right_char(0) == c(':')
                && !in_range
            {
                let save = self.pos;
                self.move_right(1);
                if self.chars_right() > 1 && self.right_char(0) == c('^') {
                    self.move_right(1);
                }
                self.scan_capname();
                if self.chars_right() < 2
                    || self.move_right_get_char() != c(':')
                    || self.move_right_get_char() != c(']')
                {
                    self.pos = save;
                }
            }
            if in_range {
                in_range = false;
                if !scan_only {
                    if ch == c('[') && !translated && !first_char {
                        class.add_char(ch_prev);
                        let sub = self.scan_char_set(case_insensitive, false)?;
                        class.add_subtraction(sub.expect("subtraction"));
                        if self.chars_right() > 0 && self.right_char(0) != c(']') {
                            return Err(self.error(
                                "a subtraction must be the last element in a character class",
                            ));
                        }
                    } else {
                        if ch_prev > ch {
                            let show = |ch: u32| char::from_u32(ch).unwrap_or('\u{FFFD}');
                            return Err(self.error(format!(
                                "[{}-{}] range in reverse order",
                                show(ch_prev),
                                show(ch)
                            )));
                        }
                        class.add_range(ch_prev, ch);
                    }
                }
            } else if self.chars_right() >= 2
                && self.right_char(0) == c('-')
                && self.right_char(1) != c(']')
            {
                ch_prev = ch;
                in_range = true;
                self.move_right(1);
            } else if self.chars_right() >= 1
                && ch == c('-')
                && !translated
                && self.right_char(0) == c('[')
                && !first_char
            {
                self.move_right(1);
                if !scan_only {
                    let sub = self.scan_char_set(case_insensitive, false)?;
                    class.add_subtraction(sub.expect("subtraction"));
                    if self.chars_right() > 0 && self.right_char(0) != c(']') {
                        return Err(self
                            .error("a subtraction must be the last element in a character class"));
                    }
                } else {
                    let _ = self.scan_char_set(case_insensitive, true);
                }
            } else if !scan_only {
                class.add_range(ch, ch);
            }
            first_char = false;
        }
        if !closed {
            return Err(self.error("unterminated [] set"));
        }
        if scan_only {
            return Ok(None);
        }
        if case_insensitive {
            class.add_lowercase();
        }
        Ok(Some(class))
    }

    fn bad_class_in_range(&self, ch: u32) -> Error {
        let ch = char::from_u32(ch).unwrap_or('\u{FFFD}');
        self.error(format!("cannot include class \\{ch} in character range"))
    }

    fn scan_decimal(&mut self) -> Result<i32> {
        let mut value: i32 = 0;
        while self.chars_right() > 0 {
            let ch = self.right_char(0);
            if !(c('0')..=c('9')).contains(&ch) {
                break;
            }
            let digit = (ch - c('0')) as i32;
            self.move_right(1);
            if value > MAX_VALUE_DIV10 || (value == MAX_VALUE_DIV10 && digit > MAX_VALUE_MOD10) {
                return Err(self.error("capture group number out of range"));
            }
            value = value * 10 + digit;
        }
        Ok(value)
    }

    fn scan_options(&mut self) {
        let mut off = false;
        while self.chars_right() > 0 {
            let ch = self.right_char(0);
            if ch == c('-') {
                off = true;
            } else if ch == c('+') {
                off = false;
            } else {
                let option = option_from_code(ch);
                if option == 0 || is_only_top_option(option) {
                    return;
                }
                if off {
                    self.options &= !option;
                } else {
                    self.options |= option;
                }
            }
            self.move_right(1);
        }
    }

    fn scan_char_escape(&mut self) -> Result<u32> {
        let ch = self.move_right_get_char();
        if (c('0')..=c('7')).contains(&ch) {
            self.move_left();
            return Ok(self.scan_octal());
        }
        match char::from_u32(ch).unwrap_or('\0') {
            'x' => {
                if self.chars_right() > 0 && self.right_char(0) == c('{') {
                    self.move_right(1);
                    self.scan_hex_until_brace()
                } else {
                    self.scan_hex(2)
                }
            }
            'u' => self.scan_hex(4),
            'a' => Ok(0x07),
            'b' => Ok(0x08),
            'e' => Ok(0x1B),
            'f' => Ok(0x0C),
            'n' => Ok(0x0A),
            'r' => Ok(0x0D),
            't' => Ok(0x09),
            'v' => Ok(0x0B),
            'c' => self.scan_control(),
            _ => {
                if is_word_char(ch) {
                    let ch = char::from_u32(ch).unwrap_or('\u{FFFD}');
                    return Err(self.error(format!("unrecognized escape sequence \\{ch}")));
                }
                Ok(ch)
            }
        }
    }

    fn scan_control(&mut self) -> Result<u32> {
        if self.chars_right() == 0 {
            return Err(self.error("missing control character"));
        }
        let mut ch = i64::from(self.move_right_get_char());
        if (i64::from(c('a'))..=i64::from(c('z'))).contains(&ch) {
            ch -= i64::from(c('a') - c('A'));
        }
        ch -= i64::from(c('@'));
        if (0..i64::from(c(' '))).contains(&ch) {
            return Ok(ch as u32);
        }
        Err(self.error("unrecognized control character"))
    }

    fn scan_hex_until_brace(&mut self) -> Result<u32> {
        let mut value: u32 = 0;
        let mut has_content = false;
        while self.chars_right() > 0 {
            let ch = self.move_right_get_char();
            if ch == c('}') {
                if !has_content {
                    return Err(self.error("insufficient hexadecimal digits"));
                }
                return Ok(value);
            }
            has_content = true;
            let Some(digit) = hex_digit(ch) else {
                return Err(self.error("missing closing }"));
            };
            value = value * 0x10 + digit;
            if value > 0x10FFFF {
                return Err(self.error("hex values may not be larger than 0x10FFFF"));
            }
        }
        Err(self.error("missing closing }"))
    }

    fn scan_hex(&mut self, mut count: usize) -> Result<u32> {
        let mut value: u32 = 0;
        if self.chars_right() >= count {
            while count > 0 {
                let Some(digit) = hex_digit(self.move_right_get_char()) else {
                    break;
                };
                value = value * 0x10 + digit;
                count -= 1;
            }
        }
        if count > 0 {
            return Err(self.error("insufficient hexadecimal digits"));
        }
        Ok(value)
    }

    fn scan_octal(&mut self) -> u32 {
        let mut count = 3.min(self.chars_right());
        let mut value: u32 = 0;
        let mut digit = self.right_char(0).wrapping_sub(c('0'));
        while count > 0 && digit <= 7 {
            value = value * 8 + digit;
            count -= 1;
            self.move_right(1);
            if self.chars_right() > 0 {
                digit = self.right_char(0).wrapping_sub(c('0'));
            }
        }
        value & 0xFF
    }

    fn move_right_get_char(&mut self) -> u32 {
        let ch = self.pattern[self.pos];
        self.pos += 1;
        ch
    }

    fn move_right(&mut self, count: usize) {
        self.pos += count;
    }

    fn move_left(&mut self) {
        self.pos -= 1;
    }

    fn right_char(&self, offset: usize) -> u32 {
        self.pattern[self.pos + offset]
    }

    fn chars_right(&self) -> usize {
        self.pattern.len() - self.pos
    }

    fn capture_slot_from_name(&self, name: &str) -> i32 {
        self.capnames
            .as_ref()
            .and_then(|names| names.get(name).copied())
            .unwrap_or(0)
    }

    fn is_capture_slot(&self, i: i32) -> bool {
        self.caps.contains_key(&i)
    }

    fn is_capture_name(&self, name: &str) -> bool {
        self.capnames
            .as_ref()
            .is_some_and(|names| names.contains_key(name))
    }

    fn use_option_n(&self) -> bool {
        self.options & EXPLICIT_CAPTURE != 0
    }

    fn use_option_i(&self) -> bool {
        self.options & IGNORE_CASE != 0
    }

    fn use_option_m(&self) -> bool {
        self.options & MULTILINE != 0
    }

    fn use_option_s(&self) -> bool {
        self.options & SINGLELINE != 0
    }

    fn use_option_x(&self) -> bool {
        self.options & IGNORE_PATTERN_WHITESPACE != 0
    }

    fn add_concatenate(&mut self) {
        let unit = self.unit.take().expect("unit");
        self.concatenation.add_child(unit);
    }

    fn unit_char(&self, t: i32, ch: u32) -> Node {
        let ch = if self.use_option_i() {
            to_lower(ch)
        } else {
            ch
        };
        Node::with_ch(t, self.options, ch)
    }

    fn add_unit_one(&mut self, ch: u32) {
        self.unit = Some(self.unit_char(tree::ONE, ch));
    }

    fn add_group(&mut self) -> Result<()> {
        let concatenation = std::mem::replace(
            &mut self.concatenation,
            Node::new(tree::CONCATENATE, self.options),
        )
        .reverse_left();
        if self.group.t == tree::TESTGROUP || self.group.t == tree::TESTREF {
            self.group.add_child(concatenation);
            if (self.group.t == tree::TESTREF && self.group.children.len() > 2)
                || self.group.children.len() > 3
            {
                return Err(self.error("too many | in (?()|)"));
            }
        } else {
            self.alternation.add_child(concatenation);
            let alternation = std::mem::replace(
                &mut self.alternation,
                Node::new(tree::ALTERNATE, self.options),
            );
            self.group.add_child(alternation);
        }
        self.unit = Some(std::mem::replace(
            &mut self.group,
            Node::new(tree::GROUP, self.options),
        ));
        Ok(())
    }

    fn pop_keep_options(&mut self) {
        self.options_stack.pop();
    }

    fn pop_options(&mut self) {
        if let Some(options) = self.options_stack.pop() {
            self.options = options;
        }
    }

    fn push_options(&mut self) {
        self.options_stack.push(self.options);
    }

    fn add_to_concatenate(&mut self, pos: usize, count: usize) {
        if count == 0 {
            return;
        }
        let node = if count > 1 {
            let mut str = self.pattern[pos..pos + count].to_vec();
            if self.use_option_i() {
                for ch in &mut str {
                    *ch = to_lower(*ch);
                }
            }
            Node::with_str(tree::MULTI, self.options, str)
        } else {
            self.unit_char(tree::ONE, self.pattern[pos])
        };
        self.concatenation.add_child(node);
    }

    fn push_group(&mut self) {
        let group = std::mem::replace(&mut self.group, Node::new(tree::GROUP, self.options));
        let alternation = std::mem::replace(
            &mut self.alternation,
            Node::new(tree::ALTERNATE, self.options),
        );
        let concatenation = std::mem::replace(
            &mut self.concatenation,
            Node::new(tree::CONCATENATE, self.options),
        );
        self.stack.push((group, alternation, concatenation));
    }

    fn pop_group(&mut self) -> Result<()> {
        let (group, alternation, concatenation) = self.stack.pop().expect("group stack");
        self.group = group;
        self.alternation = alternation;
        self.concatenation = concatenation;
        if self.group.t == tree::TESTGROUP && self.group.children.is_empty() {
            let Some(unit) = self.unit.take() else {
                return Err(self.error("illegal conditional (?(...)) expression"));
            };
            self.group.add_child(unit);
        }
        Ok(())
    }

    fn start_group(&mut self, open: Node) {
        self.group = open;
        self.alternation = Node::new(tree::ALTERNATE, self.options);
        self.concatenation = Node::new(tree::CONCATENATE, self.options);
    }

    fn add_alternate(&mut self) {
        let concatenation = std::mem::replace(
            &mut self.concatenation,
            Node::new(tree::CONCATENATE, self.options),
        )
        .reverse_left();
        if self.group.t == tree::TESTGROUP || self.group.t == tree::TESTREF {
            self.group.add_child(concatenation);
        } else {
            self.alternation.add_child(concatenation);
        }
    }

    fn is_true_quantifier(&self) -> bool {
        let mut chars = self.chars_right();
        if chars == 0 {
            return false;
        }
        let start = self.pos;
        let mut ch = self.pattern[start];
        if ch != c('{') {
            return ch <= c('{') && category(ch) >= Q;
        }
        let mut pos = start;
        loop {
            chars -= 1;
            if chars == 0 {
                break;
            }
            pos += 1;
            ch = self.pattern[pos];
            if !(c('0')..=c('9')).contains(&ch) {
                break;
            }
        }
        if chars == 0 || pos - start == 1 {
            return false;
        }
        if ch == c('}') {
            return true;
        }
        if ch != c(',') {
            return false;
        }
        loop {
            chars -= 1;
            if chars == 0 {
                break;
            }
            pos += 1;
            ch = self.pattern[pos];
            if !(c('0')..=c('9')).contains(&ch) {
                break;
            }
        }
        chars > 0 && ch == c('}')
    }
}

fn hex_digit(ch: u32) -> Option<u32> {
    char::from_u32(ch).and_then(|ch| ch.to_digit(16))
}

trait AsciiUpper {
    fn is_ascii_uppercase_u32(&self) -> bool;
}

impl AsciiUpper for u32 {
    fn is_ascii_uppercase_u32(&self) -> bool {
        char::from_u32(*self).is_some_and(|ch| ch.is_ascii_uppercase())
    }
}
