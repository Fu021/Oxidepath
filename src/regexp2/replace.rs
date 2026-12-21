//! Replacement patterns, ported from regexp2 `replace.go`, `syntax/replacerdata.go` and the
//! parser's `scanReplacement`/`scanDollar`. Only the left-to-right path is kept because
//! right-to-left matching cannot be enabled from a pattern.

use super::{
    Error,
    charclass::is_word_char,
    code::Code,
    runner::{self, Found},
};

const LEFT_PORTION: i32 = -1;
const RIGHT_PORTION: i32 = -2;
const LAST_GROUP: i32 = -3;
const WHOLE_STRING: i32 = -4;

const MAX_VALUE_DIV10: i32 = i32::MAX / 10;
const MAX_VALUE_MOD10: i32 = i32::MAX % 10;

enum Piece {
    Text(String),
    Group(i32),
}

struct Scanner<'a> {
    code: &'a Code,
    text: Vec<char>,
    pos: usize,
    raw: &'a str,
}

impl Scanner<'_> {
    fn right(&self) -> usize {
        self.text.len() - self.pos
    }

    fn peek(&self) -> char {
        self.text[self.pos]
    }

    fn is_capture_slot(&self, i: i32) -> bool {
        match &self.code.caps {
            Some(caps) => caps.contains_key(&i),
            None => i >= 0 && (i as usize) < self.code.capsize,
        }
    }

    fn scan_decimal(&mut self) -> Result<i32, Error> {
        let mut value: i32 = 0;
        while self.right() > 0 && self.peek().is_ascii_digit() {
            let digit = self.peek() as i32 - '0' as i32;
            self.pos += 1;
            if value > MAX_VALUE_DIV10 || (value == MAX_VALUE_DIV10 && digit > MAX_VALUE_MOD10) {
                return Err(Error {
                    message: "capture group number out of range".to_owned(),
                    pattern: self.raw.to_owned(),
                });
            }
            value = value * 10 + digit;
        }
        Ok(value)
    }

    fn scan_capname(&mut self) -> String {
        let start = self.pos;
        while self.right() > 0 && is_word_char(u32::from(self.peek())) {
            self.pos += 1;
        }
        self.text[start..self.pos].iter().collect()
    }

    /// `scanDollar`: the text after a `$`, or `None` when the `$` stays literal.
    fn scan_dollar(&mut self) -> Result<Option<i32>, Error> {
        if self.right() == 0 {
            return Ok(None);
        }
        let backpos = self.pos;
        let mut ch = self.peek();
        let mut angled = false;
        if ch == '{' && self.right() > 1 {
            angled = true;
            self.pos += 1;
            ch = self.peek();
        }
        if ch.is_ascii_digit() {
            let capnum = self.scan_decimal()?;
            if (!angled || (self.right() > 0 && self.bump() == '}')) && self.is_capture_slot(capnum)
            {
                return Ok(Some(capnum));
            }
        } else if angled && is_word_char(u32::from(ch)) {
            let name = self.scan_capname();
            if self.right() > 0
                && self.bump() == '}'
                && let Some(&capnum) = self.code.capnames.get(&name)
            {
                return Ok(Some(capnum));
            }
        } else if !angled {
            let special = match ch {
                '$' => {
                    self.pos += 1;
                    return Ok(None);
                }
                '&' => Some(0),
                '`' => Some(LEFT_PORTION),
                '\'' => Some(RIGHT_PORTION),
                '+' => Some(LAST_GROUP),
                '_' => Some(WHOLE_STRING),
                _ => None,
            };
            if let Some(special) = special {
                self.pos += 1;
                return Ok(Some(special));
            }
        }
        self.pos = backpos;
        Ok(None)
    }

    fn bump(&mut self) -> char {
        let ch = self.peek();
        self.pos += 1;
        ch
    }
}

fn parse(code: &Code, replacement: &str) -> Result<Vec<Piece>, Error> {
    let mut scanner = Scanner {
        code,
        text: replacement.chars().collect(),
        pos: 0,
        raw: replacement,
    };
    let mut pieces = Vec::new();
    let mut literal = String::new();
    while scanner.right() > 0 {
        let ch = scanner.bump();
        if ch != '$' {
            literal.push(ch);
            continue;
        }
        match scanner.scan_dollar()? {
            Some(slot) => {
                if !literal.is_empty() {
                    pieces.push(Piece::Text(std::mem::take(&mut literal)));
                }
                let slot = match &code.caps {
                    Some(caps) if slot >= 0 => caps.get(&slot).copied().unwrap_or(0),
                    _ => slot,
                };
                pieces.push(Piece::Group(slot));
            }
            None => literal.push('$'),
        }
    }
    if !literal.is_empty() {
        pieces.push(Piece::Text(literal));
    }
    Ok(pieces)
}

fn push(output: &mut String, text: &[u32]) {
    output.extend(text.iter().filter_map(|&ch| char::from_u32(ch)));
}

fn append_group(output: &mut String, text: &[u32], found: &Found, group: usize) {
    if let Some(&(index, length)) = found.groups.get(group).and_then(Option::as_ref) {
        push(output, &text[index..index + length]);
    }
}

pub(super) fn replace(code: &Code, input: &str, replacement: &str) -> Result<String, Error> {
    let pieces = parse(code, replacement)?;
    let text = input.chars().map(u32::from).collect::<Vec<_>>();
    let Some(mut found) = runner::find(code, &text, 0) else {
        return Ok(input.to_owned());
    };
    let mut output = String::new();
    let mut previous = 0;
    loop {
        push(&mut output, &text[previous..found.index]);
        previous = found.index + found.length;
        for piece in &pieces {
            match piece {
                Piece::Text(literal) => output.push_str(literal),
                &Piece::Group(slot) if slot >= 0 => {
                    append_group(&mut output, &text, &found, slot as usize);
                }
                &Piece::Group(LEFT_PORTION) => push(&mut output, &text[..found.index]),
                &Piece::Group(RIGHT_PORTION) => push(&mut output, &text[previous..]),
                &Piece::Group(LAST_GROUP) => {
                    append_group(&mut output, &text, &found, found.groups.len() - 1);
                }
                &Piece::Group(WHOLE_STRING) => push(&mut output, &text),
                // Lower slots address no group or special, so they add nothing.
                Piece::Group(_) => {}
            }
        }
        let mut start = found.end;
        if found.length == 0 {
            if found.end == text.len() {
                break;
            }
            start += 1;
        }
        match runner::find(code, &text, start) {
            Some(next) => found = next,
            None => break,
        }
    }
    push(&mut output, &text[previous..]);
    Ok(output)
}
