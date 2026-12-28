//! The block style that `yaml.Marshal` of go-yaml v3 writes, ported from its `encode.go` and
//! `emitterc.go` for plain values without tags, anchors, comments or line folding.

use std::cmp::Ordering;

use super::resolve_plain;

const INDENT: usize = 4;
const MAX_SIMPLE_KEY: usize = 128;

pub(crate) enum Node<'a> {
    /// `null`, a boolean or a number in the spelling of Go.
    Literal(String),
    Str(&'a str),
    Seq(Vec<Node<'a>>),
    Map(Vec<(&'a str, Node<'a>)>),
}

/// The document of `node`, ending with a line break.
pub(crate) fn to_string(node: &Node<'_>) -> String {
    let mut emitter = Emitter {
        out: String::new(),
        column: 0,
        whitespace: true,
        indention: true,
        indent: None,
    };
    emitter.node(node, false);
    emitter.write_indent();
    emitter.out
}

/// The order in which go-yaml writes the keys of a map.
pub(crate) fn sort_keys<T>(entries: &mut [(&str, T)]) {
    // The comparison is not a strict order for every input, which `sort_by` may answer with a
    // panic. Go sorts short lists by insertion as well.
    for end in 1..entries.len() {
        for at in (1..=end).rev() {
            if key_order(entries[at].0, entries[at - 1].0) != Ordering::Less {
                break;
            }
            entries.swap(at, at - 1);
        }
    }
}

fn key_order(left: &str, right: &str) -> Ordering {
    let left: Vec<char> = left.chars().collect();
    let right: Vec<char> = right.chars().collect();
    let mut digits = false;
    for (at, (&a, &b)) in left.iter().zip(&right).enumerate() {
        if a == b {
            digits = a.is_ascii_digit();
            continue;
        }
        match (a.is_alphabetic(), b.is_alphabetic()) {
            (true, true) => return a.cmp(&b),
            (false, false) => {}
            // Letters follow other characters, except right behind a digit.
            (letter, _) if letter == digits => return Ordering::Less,
            _ => return Ordering::Greater,
        }
        // Zeros behind a nonzero digit count towards the number.
        let within = (a == '0' || b == '0')
            && left[..at]
                .iter()
                .rev()
                .take_while(|digit| digit.is_ascii_digit())
                .any(|&digit| digit != '0');
        let number = |text: &[char]| {
            text[at..]
                .iter()
                .map_while(|digit| digit.to_digit(10))
                .fold((i64::from(within), at), |(number, end), digit| {
                    let number = number.wrapping_mul(10).wrapping_add(digit.into());
                    (number, end + 1)
                })
        };
        return number(&left).cmp(&number(&right)).then(a.cmp(&b));
    }
    left.len().cmp(&right.len())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Style {
    Plain,
    Single,
    Double,
    Literal,
}

struct Emitter {
    out: String,
    column: usize,
    /// The last character was whitespace.
    whitespace: bool,
    /// The line holds nothing but indentation and `-`, `?` or `:` indicators.
    indention: bool,
    indent: Option<usize>,
}

impl Emitter {
    fn node(&mut self, node: &Node<'_>, in_sequence: bool) {
        match node {
            Node::Literal(text) => self.plain(text),
            Node::Str(text) => self.scalar(text, false, in_sequence),
            Node::Seq(items) if items.is_empty() => self.indicator("[]", true, false),
            Node::Map(entries) if entries.is_empty() => self.indicator("{}", true, false),
            Node::Seq(items) => {
                let outer = self.increase_indent(in_sequence);
                for item in items {
                    self.write_indent();
                    self.indicator("-", true, true);
                    self.node(item, true);
                }
                self.indent = outer;
            }
            Node::Map(entries) => {
                let outer = self.increase_indent(in_sequence);
                for (key, value) in entries {
                    self.write_indent();
                    if !key.contains(is_break) && key.len() <= MAX_SIMPLE_KEY {
                        self.scalar(key, true, false);
                        self.indicator(":", false, false);
                    } else {
                        self.indicator("?", true, true);
                        self.scalar(key, false, false);
                        self.write_indent();
                        self.indicator(":", true, true);
                    }
                    self.node(value, false);
                }
                self.indent = outer;
            }
        }
    }

    fn scalar(&mut self, text: &str, simple_key: bool, in_sequence: bool) {
        let outer = match self.indent {
            None => self.indent.replace(INDENT),
            Some(_) => self.increase_indent(in_sequence),
        };
        match style(text, simple_key) {
            Style::Plain => self.plain(text),
            Style::Single => {
                self.indicator("'", true, false);
                self.lines(&text.replace('\'', "''"), false);
                self.indicator("'", false, false);
            }
            Style::Double => {
                self.indicator("\"", true, false);
                // go-yaml only looks for a byte order mark at the start of the whole text.
                let all = text.starts_with('\u{feff}');
                for ch in text.chars() {
                    self.escape(ch, all);
                }
                self.indicator("\"", false, false);
            }
            Style::Literal => {
                self.indicator("|", true, false);
                if text.starts_with(|first| first == ' ' || is_break(first)) {
                    self.indicator(&INDENT.to_string(), false, false);
                }
                let mut last = text.chars().rev();
                if !last.next().is_some_and(is_break) {
                    self.indicator("-", false, false);
                } else if last.next().is_none_or(is_break) {
                    self.indicator("+", false, false);
                }
                self.put_break();
                self.whitespace = true;
                self.lines(text, true);
            }
        }
        self.indent = outer;
    }

    fn plain(&mut self, text: &str) {
        if !self.whitespace {
            self.write(" ");
        }
        self.write(text);
        self.whitespace = false;
        self.indention = false;
    }

    /// Writes text as it is and indents every line that is not empty.
    fn lines(&mut self, text: &str, mut fresh: bool) {
        for ch in text.chars() {
            if is_break(ch) {
                self.out.push(ch);
                self.column = 0;
                self.indention = true;
                fresh = true;
            } else {
                if fresh {
                    self.write_indent();
                }
                self.out.push(ch);
                self.column += 1;
                self.indention = false;
                fresh = false;
            }
        }
    }

    fn escape(&mut self, ch: char, all: bool) {
        let short = match ch {
            '\0' => '0',
            '\x07' => 'a',
            '\x08' => 'b',
            '\t' => 't',
            '\n' => 'n',
            '\x0b' => 'v',
            '\x0c' => 'f',
            '\r' => 'r',
            '\x1b' => 'e',
            '"' => '"',
            '\\' => '\\',
            '\u{85}' => 'N',
            '\u{a0}' if all => '_',
            '\u{2028}' => 'L',
            '\u{2029}' => 'P',
            _ if !all && is_printable(ch) => {
                self.out.push(ch);
                self.column += 1;
                return;
            }
            _ => {
                let code = u32::from(ch);
                return self.write(&match code {
                    0..=0xff => format!("\\x{code:02X}"),
                    0x100..=0xffff => format!("\\u{code:04X}"),
                    _ => format!("\\U{code:08X}"),
                });
            }
        };
        self.out.push('\\');
        self.out.push(short);
        self.column += 2;
    }

    fn increase_indent(&mut self, in_sequence: bool) -> Option<usize> {
        self.indent.replace(match self.indent {
            None => 0,
            // The first step inside a sequence only skips the "- " indicator.
            Some(indent) if in_sequence => indent + 2,
            Some(indent) => (indent / INDENT + 1) * INDENT,
        })
    }

    fn write_indent(&mut self) {
        let indent = self.indent.unwrap_or(0);
        if !self.indention || self.column > indent || self.column == indent && !self.whitespace {
            self.put_break();
        }
        while self.column < indent {
            self.write(" ");
        }
        self.whitespace = true;
    }

    fn indicator(&mut self, text: &str, spaced: bool, indention: bool) {
        if spaced && !self.whitespace {
            self.write(" ");
        }
        self.write(text);
        self.whitespace = false;
        self.indention &= indention;
    }

    fn write(&mut self, text: &str) {
        self.out.push_str(text);
        self.column += text.chars().count();
    }

    fn put_break(&mut self) {
        self.out.push('\n');
        self.column = 0;
        self.indention = true;
    }
}

/// The style that the encoder asks for, narrowed to what the emitter allows for the text.
fn style(text: &str, simple_key: bool) -> Style {
    let allowed = Allowed::analyze(text);
    if text.contains('\n') {
        return if simple_key || !allowed.block {
            Style::Double
        } else {
            Style::Literal
        };
    }
    if resolve_plain("", text).0 != "!!str" || is_base60_float(text) || is_old_bool(text) {
        Style::Double
    } else if allowed.plain {
        Style::Plain
    } else if allowed.single {
        Style::Single
    } else {
        Style::Double
    }
}

struct Allowed {
    plain: bool,
    single: bool,
    block: bool,
}

impl Allowed {
    fn analyze(text: &str) -> Self {
        let mut indicators = text.starts_with("---") || text.starts_with("...");
        let (mut tabs, mut special, mut line_breaks) = (false, false, false);
        let (mut break_space, mut space_break) = (false, false);
        let mut previous = None;
        let mut chars = text.chars().peekable();
        while let Some(ch) = chars.next() {
            let next_blank = chars.peek().is_none_or(|&next| next == ' ' || next == '\t');
            indicators |= match (previous, ch) {
                (
                    None,
                    '#' | ',' | '[' | ']' | '{' | '}' | '&' | '*' | '!' | '|' | '>' | '\'' | '"'
                    | '%' | '@' | '`',
                ) => true,
                (None, '?' | '-') | (_, ':') => next_blank,
                (Some(before), '#') => matches!(before, ' ' | '\t' | '\0') || is_break(before),
                _ => false,
            };
            tabs |= ch == '\t';
            special |= !matches!(ch, '\t' | '\n') && !is_printable(ch);
            if ch == ' ' {
                break_space |= previous.is_some_and(is_break);
            } else if is_break(ch) {
                line_breaks = true;
                space_break |= previous == Some(' ');
            }
            previous = Some(ch);
        }
        let edge = |ch: char| ch == ' ' || is_break(ch);
        let single = !(break_space || space_break || tabs || special);
        Self {
            plain: single
                && !indicators
                && !line_breaks
                && !text.starts_with(edge)
                && !text.ends_with(edge),
            single,
            block: !text.ends_with(' ') && !space_break && !special,
        }
    }
}

fn is_break(ch: char) -> bool {
    matches!(ch, '\r' | '\n' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

/// Whether quoted text shows the character unescaped. go-yaml lacks everything above U+FFFF.
fn is_printable(ch: char) -> bool {
    matches!(ch, ' '..='~' | '\u{a0}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}') && ch != '\u{feff}'
}

/// Booleans of YAML 1.1, which go-yaml quotes for the sake of other parsers.
fn is_old_bool(text: &str) -> bool {
    [
        "y", "Y", "yes", "Yes", "YES", "on", "On", "ON", "n", "N", "no", "No", "NO", "off", "Off",
        "OFF",
    ]
    .contains(&text)
}

/// `^[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+(?:\.[0-9_]*)?$`
fn is_base60_float(text: &str) -> bool {
    let text = text.strip_prefix(['-', '+']).unwrap_or(text);
    let digits_or_underscores = |text: &str| {
        text.bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'_')
    };
    let Some((first, rest)) = text.split_once(':') else {
        return false;
    };
    let (rest, fraction) = rest.split_once('.').unwrap_or((rest, ""));
    first.starts_with(|ch: char| ch.is_ascii_digit())
        && digits_or_underscores(first)
        && digits_or_underscores(fraction)
        && rest
            .split(':')
            .all(|part| matches!(part.as_bytes(), [b'0'..=b'9'] | [b'0'..=b'5', b'0'..=b'9']))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seq<'a>(items: &[&'a str]) -> Node<'a> {
        Node::Seq(items.iter().map(|item| Node::Str(item)).collect())
    }

    #[test]
    fn nests_like_go_yaml() {
        let node = Node::Map(vec![
            (
                "a",
                Node::Seq(vec![
                    seq(&["x", "y"]),
                    Node::Map(vec![("k", seq(&["z"])), ("l", Node::Literal("1".into()))]),
                ]),
            ),
            (
                "b",
                Node::Map(vec![("c", Node::Seq(vec![])), ("d", Node::Map(vec![]))]),
            ),
            ("e", Node::Str("two\nlines\n")),
        ]);
        assert_eq!(
            to_string(&node),
            "a:\n    - - x\n      - \"y\"\n    - k:\n        - z\n      l: 1\nb:\n    c: []\n    d: {}\n\
             e: |\n    two\n    lines\n"
        );
    }

    #[test]
    fn quotes_like_go_yaml() {
        for (text, expected) in [
            ("a:b", "a:b"),
            ("a: b", "'a: b'"),
            ("it's", "it's"),
            ("'q", "'''q'"),
            ("", "\"\""),
            ("12", "\"12\""),
            ("1:20", "\"1:20\""),
            ("off", "\"off\""),
            (" a", "' a'"),
            ("a\tb", "\"a\\tb\""),
            ("\u{1f1ed}", "\"\\U0001F1ED\""),
            ("中文", "中文"),
            ("2001-01-01", "\"2001-01-01\""),
            ("a #b", "'a #b'"),
            ("a\nb", "|-\n  a\n  b"),
            (" a\n\n", "|4+\n   a\n\n"),
        ] {
            assert_eq!(
                to_string(&seq(&[text])),
                format!("- {expected}\n").replace("\n\n\n", "\n\n"),
                "{text:?}"
            );
        }
    }

    #[test]
    fn sorts_keys_naturally() {
        let mut keys = ["b10", "b9", "a", "B", "a-b", "ab", "a1"].map(|key| (key, ()));
        sort_keys(&mut keys);
        assert_eq!(
            keys.map(|(key, ())| key),
            ["B", "a", "a-b", "a1", "ab", "b9", "b10"]
        );
    }
}
