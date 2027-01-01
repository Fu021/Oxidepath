//! The expression syntax used by the configuration editor. A path is a
//! pipeline of traversals, also used to locate the targets of an update.
use std::borrow::Cow;

use super::{Result, metadata::Property, node::Node};

const ARITHMETIC: u8 = 8;

pub(super) enum Expr {
    Input,
    Literal(Node),
    Variable(String),
    Conditional {
        branches: Vec<(Expr, Expr)>,
        fallback: Box<Expr>,
    },
    Binding {
        by_ref: bool,
        source: Box<Expr>,
        name: String,
        initial: Option<Box<Expr>>,
        body: Box<Expr>,
    },
    String(String),
    Key(String),
    Subscript(Box<Expr>, Box<Expr>),
    Slice {
        base: Box<Expr>,
        start: Option<Box<Expr>>,
        end: Option<Box<Expr>>,
    },
    Each,
    Descendants {
        include_keys: bool,
    },
    Collect(Option<Box<Expr>>),
    Object(Vec<(Expr, Expr)>),
    Call(String, Vec<Expr>),
    SetProperty {
        property: Property,
        target: Box<Expr>,
        value: Box<Expr>,
        relative: bool,
    },
    Binary(Cow<'static, str>, Box<Expr>, Box<Expr>),
}

struct Parser<'a> {
    source: &'a str,
    rest: &'a str,
    depth: usize,
    steps: usize,
}

pub(super) fn parse(text: &str) -> Result<Expr> {
    let (expr, parser) = prefix(text)?;
    if !parser.rest.is_empty() {
        return Err(parser.error());
    }
    Ok(expr)
}

pub(super) fn interpolation(text: &str) -> Result<(Expr, &str)> {
    // Nested calls and quoted strings can each contain a closing parenthesis.
    let (expr, parser) = prefix(text)?;
    let after = parser
        .rest
        .strip_prefix(')')
        .ok_or("unterminated interpolation")?;
    Ok((expr, after))
}

fn prefix(text: &str) -> Result<(Expr, Parser<'_>)> {
    let mut parser = Parser {
        source: text,
        rest: text,
        depth: 0,
        steps: 0,
    };
    let expr = parser.expr(0)?;
    parser.skip();
    Ok((expr, parser))
}

impl Parser<'_> {
    fn skip(&mut self) {
        self.rest = self.rest.trim_start();
        while self.rest.starts_with('#') {
            self.rest = self
                .rest
                .split_once('\n')
                .map_or("", |(_, s)| s.trim_start());
        }
    }

    fn error(&self) -> String {
        format!(
            "invalid input text {:?}",
            self.rest.chars().take(30).collect::<String>()
        )
    }

    fn lexer_error(&self, token: &str) -> String {
        let prefix = &self.source[..self.source.len() - token.len()];
        let line = prefix.matches('\n').count() + 1;
        let column = prefix
            .rsplit('\n')
            .next()
            .unwrap_or_default()
            .chars()
            .count()
            + 1;
        let mut sample = token.chars().take(16).collect::<String>();
        if sample.len() < token.len() {
            sample.push_str("...");
        }
        format!("{line}:{column}: lexer: invalid input text {sample:?}")
    }

    fn eat(&mut self, token: &str) -> bool {
        if let Some(rest) = self.rest.strip_prefix(token) {
            self.rest = rest;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, token: &str) -> Result<()> {
        self.skip();
        if self.eat(token) {
            Ok(())
        } else {
            Err(self.error())
        }
    }

    fn step(&mut self) -> Result<()> {
        self.steps += 1;
        if self.steps > 256 || self.depth > 64 {
            return Err("expression is too deeply nested".into());
        }
        Ok(())
    }

    fn expr(&mut self, minimum: u8) -> Result<Expr> {
        self.depth += 1;
        self.step()?;
        self.skip();
        let mut lhs = self.primary()?;
        loop {
            self.skip();
            if minimum <= 2
                && let Some(keyword) = ["as", "ref"].into_iter().find(|keyword| {
                    self.rest
                        .strip_prefix(keyword)
                        .is_some_and(|s| s.is_empty() || s.starts_with(char::is_whitespace))
                })
            {
                let by_ref = keyword == "ref";
                self.eat(keyword);
                self.skip();
                if !self.eat("$") {
                    if !self.rest.is_empty() {
                        self.primary()?;
                    }
                    return Err(format!("'{keyword}' expects 2 args but there is 1"));
                }
                let name = self.word()?;
                self.skip();
                let initial = if self.eat("ireduce") {
                    self.expect("(")?;
                    let initial = self.expr(0)?;
                    self.expect(";")?;
                    Some(Box::new(initial))
                } else {
                    self.expect("|")?;
                    None
                };
                let body = Box::new(self.expr(0)?);
                if initial.is_some() {
                    self.expect(")")?;
                }
                self.depth -= 1;
                return Ok(Expr::Binding {
                    by_ref,
                    source: Box::new(lhs),
                    name,
                    initial,
                    body,
                });
            }
            if self.eat("?") {
                self.step()?;
                lhs = Expr::Call("optional".into(), vec![lhs]);
                continue;
            }
            if self.rest.starts_with('[') {
                self.step()?;
                lhs = self.index(lhs)?;
                continue;
            }
            if self.eat(".") {
                self.step()?;
                lhs = Expr::Binary("|".into(), Box::new(lhs), Box::new(self.field()?));
                continue;
            }
            if minimum <= 3 && self.rest.starts_with(char::is_alphabetic) {
                let end = self
                    .rest
                    .find(|c: char| !Self::is_word(c))
                    .unwrap_or(self.rest.len());
                if let Some(property) = Property::named(&self.rest[..end]) {
                    self.step()?;
                    self.rest = &self.rest[end..];
                    self.skip();
                    let relative = self.eat("|=");
                    if !relative {
                        self.expect("=")?;
                    }
                    let value = self.expr(4)?;
                    lhs = Expr::SetProperty {
                        property,
                        target: Box::new(lhs),
                        value: Box::new(value),
                        relative,
                    };
                    continue;
                }
            }
            let Some((op, level)) = self.operator() else {
                break;
            };
            if level < minimum {
                break;
            }
            self.eat(op);
            // A minus immediately before digits belongs to the next number.
            if op == "-" && self.rest.starts_with(|ch: char| ch.is_ascii_digit()) {
                return Err("bad expression, please check expression syntax".into());
            }
            let op = if op == "*" && self.rest.starts_with(['+', '?', 'n', 'd', 'c']) {
                let rest = self.rest.trim_start_matches(['+', '?', 'n', 'd', 'c']);
                let flags = &self.rest[..self.rest.len() - rest.len()];
                self.rest = rest;
                Cow::Owned(format!("*{flags}"))
            } else {
                Cow::Borrowed(op)
            };
            self.skip();
            if (matches!(&*op, "//" | "/" | "%") || op.starts_with('*') && op != "*=")
                && (self.rest.is_empty() || self.rest.starts_with('='))
            {
                return Err(format!("'{op}' expects 2 args but there is 1"));
            }
            // The embedded processor groups arithmetic from the right,
            // with the same precedence for +, -, *, / and %.
            let rhs = self.expr(if level == ARITHMETIC {
                level
            } else {
                level + 1
            })?;
            lhs = Expr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        self.depth -= 1;
        Ok(lhs)
    }

    fn operator(&self) -> Option<(&'static str, u8)> {
        const OPS: &[(&str, u8)] = &[
            ("|=", 3),
            ("+=", 3),
            ("-=", 3),
            ("*=", 3),
            ("==", 7),
            ("!=", 7),
            (">=", 7),
            ("<=", 7),
            ("//", 4),
            ("|", 1),
            (",", 0),
            ("=", 3),
            ("or", 5),
            ("and", 6),
            (">", 7),
            ("<", 7),
            ("+", ARITHMETIC),
            ("-", ARITHMETIC),
            ("*", ARITHMETIC),
            ("/", ARITHMETIC),
            ("%", ARITHMETIC),
        ];
        OPS.iter()
            .copied()
            .find(|(op, _)| self.rest.starts_with(op))
    }

    fn operation(name: &str) -> bool {
        Property::named(name).is_some()
            || matches!(
                name,
                "eval"
                    | "pivot"
                    | "root"
                    | "now"
                    | "from_unix"
                    | "fromunix"
                    | "to_unix"
                    | "tounix"
                    | "format_datetime"
                    | "tz"
                    | "with_dtf"
                    | "error"
                    | "array_to_map"
                    | "arraytomap"
                    | "sortKeys"
                    | "load_base64"
                    | "loadbase64"
                    | "split_doc"
                    | "splitDoc"
                    | "fi"
                    | "fileIndex"
                    | "file_index"
                    | "di"
                    | "documentIndex"
                    | "document_index"
                    | "line"
                    | "column"
                    | "filename"
                    | "key"
                    | "is_key"
                    | "min"
                    | "max"
                    | "with"
                    | "setpath"
                    | "path"
                    | "parent"
                    | "parents"
                    | "explode"
                    | "kind"
                    | "type"
                    | "tag"
                    | "select"
                    | "first"
                    | "filter"
                    | "map"
                    | "map_values"
                    | "del"
                    | "delpaths"
                    | "pick"
                    | "omit"
                    | "flatten"
                    | "has"
                    | "keys"
                    | "all"
                    | "all_c"
                    | "any"
                    | "any_c"
                    | "not"
                    | "length"
                    | "contains"
                    | "sort"
                    | "reverse"
                    | "unique"
                    | "sort_by"
                    | "unique_by"
                    | "group_by"
                    | "sort_keys"
                    | "to_entries"
                    | "from_entries"
                    | "with_entries"
                    | "to_yaml"
                    | "from_yaml"
                    | "to_json"
                    | "from_json"
                    | "to_string"
                    | "tostring"
                    | "to_number"
                    | "tonumber"
                    | "load"
                    | "load_str"
                    | "env"
                    | "strenv"
                    | "envsubst"
                    | "nu"
                    | "ne"
                    | "ff"
                    | "test"
                    | "sub"
                    | "match"
                    | "capture"
                    | "join"
                    | "split"
                    | "trim"
                    | "upcase"
                    | "downcase"
                    | "startswith"
                    | "endswith"
                    | "@yaml"
                    | "@yamld"
                    | "@jsond"
                    | "@sh"
                    | "@base64url"
                    | "@base64urld"
                    | "@base64"
                    | "@base64d"
                    | "@json"
                    | "@uri"
                    | "@urid"
            )
    }

    fn conditional(&mut self) -> Result<Expr> {
        let mut branches = Vec::new();
        loop {
            let condition = self.expr(0)?;
            self.skip();
            if !self.eat("then") {
                return Err(if self.rest.starts_with("else") {
                    "bad expression, `else` must follow `then`".into()
                } else {
                    self.error()
                });
            }
            branches.push((condition, self.expr(0)?));
            self.skip();
            if !self.eat("elif") {
                break;
            }
        }
        let fallback = if self.eat("else") {
            self.expr(0)?
        } else {
            Expr::Input
        };
        self.skip();
        if !self.eat("end") {
            return Err("bad expression, could not find matching `end`".into());
        }
        Ok(Expr::Conditional {
            branches,
            fallback: Box::new(fallback),
        })
    }

    fn primary(&mut self) -> Result<Expr> {
        if self.eat("(") {
            let inner = self.expr(0)?;
            self.expect(")")?;
            return Ok(inner);
        }
        if self.eat("$") {
            return Ok(Expr::Variable(self.word()?));
        }
        if self.eat("..") {
            return Ok(Expr::Descendants {
                include_keys: self.eat("."),
            });
        }
        if self.eat(".") {
            return self.field();
        }
        if self.eat("[") {
            self.skip();
            if self.eat("]") {
                return Ok(Expr::Collect(None));
            }
            let values = self.expr(0)?;
            self.expect("]")?;
            return Ok(Expr::Collect(Some(Box::new(values))));
        }
        if self.eat("{") {
            let mut entries = Vec::new();
            self.skip();
            if !self.eat("}") {
                loop {
                    let key = self.expr(3)?;
                    self.expect(":")?;
                    let value = self.expr(3)?;
                    entries.push((key, value));
                    self.skip();
                    if self.eat("}") {
                        break;
                    }
                    self.expect(",")?;
                }
            }
            return Ok(Expr::Object(entries));
        }
        if self.rest.starts_with('"') {
            return Ok(Expr::String(self.quoted()?));
        }
        if self
            .rest
            .starts_with(|ch: char| ch.is_ascii_digit() || ch == '-')
        {
            if let Some(hex) = self
                .rest
                .strip_prefix("0x")
                .or_else(|| self.rest.strip_prefix("0X"))
            {
                let suffix = hex.trim_start_matches(|c: char| c.is_ascii_hexdigit());
                if suffix.len() < hex.len() {
                    let value = Node::int(&self.rest[..self.rest.len() - suffix.len()]);
                    self.rest = suffix;
                    if self.rest.starts_with('_') {
                        return Err(self.lexer_error(self.rest));
                    }
                    return Ok(Expr::Literal(value));
                }
            }
            let mut previous = None;
            let count = self
                .rest
                .bytes()
                .take_while(|&byte| {
                    let numeric = byte.is_ascii_digit()
                        || matches!(byte, b'.' | b'e' | b'E')
                        || matches!(byte, b'-' | b'+')
                            && matches!(previous, None | Some(b'e' | b'E'));
                    previous = Some(byte);
                    numeric
                })
                .count();
            let text = &self.rest[..count];
            let value = Node::plain(text.to_owned());
            if !matches!(value.tag(), "!!int" | "!!float") {
                return Err(self.error());
            }
            self.rest = &self.rest[count..];
            if self.rest.starts_with(['_', 'o', 'O', 'b', 'B', 'x', 'X']) {
                return Err(self.lexer_error(self.rest));
            }
            return Ok(Expr::Literal(value));
        }
        let token = self.rest;
        let name = self.word()?;
        if matches!(name.as_str(), "true" | "false" | "null") {
            return Ok(Expr::Literal(Node::plain(name)));
        }
        self.skip();
        if name == "comments" && self.rest.starts_with('=') {
            return Err("'comments =' expects 2 args but there is 1".into());
        }
        if name == "root" && self.rest.starts_with('.') {
            return Err("bad expression, please check expression syntax".into());
        }
        if name == "if" {
            return self.conditional();
        }
        // Reject unknown operations before evaluating their arguments. The diagnostic
        // counts Unicode characters and shows at most sixteen input characters.
        if !Self::operation(&name) {
            // A valid operator prefix is a separate token. Report the position
            // of the unrecognized suffix (for example, "_by" in "max_by").
            let start = name
                .char_indices()
                .rev()
                .find(|(end, _)| Self::operation(&name[..*end]))
                .map_or(0, |(end, _)| end);
            let token = &token[start..];
            return Err(self.lexer_error(token));
        }
        let mut args = Vec::new();
        if self.eat("(") {
            self.skip();
            if matches!(name.as_str(), "env" | "strenv") {
                let Some((key, rest)) = self.rest.split_once(')') else {
                    return Err(self.error());
                };
                args.push(Expr::Literal(Node::string(key.trim())));
                self.rest = rest;
            } else if !self.eat(")") {
                loop {
                    args.push(self.expr(0)?);
                    self.skip();
                    if self.eat(")") {
                        break;
                    }
                    self.expect(";")?;
                }
            }
        }
        if name == "first" && args.is_empty() {
            return Err("'|' expects 2 args but there is 1".into());
        }
        if args.is_empty() && matches!(name.as_str(), "error" | "sortKeys" | "sort_keys") {
            return Err(format!("'{name}' expects 1 arg but received none"));
        }
        Ok(Expr::Call(name, args))
    }

    fn field(&mut self) -> Result<Expr> {
        if self.rest.starts_with('"') {
            return Ok(Expr::Key(self.quoted()?));
        }
        if self.rest.starts_with('[') {
            return self.index(Expr::Input);
        }
        if self.eat("<<") {
            return Ok(Expr::Key("<<".into()));
        }
        if self.eat("*") {
            return Ok(Expr::Each);
        }
        if self.rest.starts_with(Self::is_word) {
            // Unquoted path components include punctuation such as '+'.
            // Arithmetic on a field requires a separating space.
            let mut key = self.word()?;
            while self.rest.starts_with(['+', '*', '/', '%']) && !self.rest.starts_with("+=") {
                let mut chars = self.rest.chars();
                let ch = chars.next().unwrap();
                let has_word = chars.as_str().starts_with(Self::is_word);
                // '/' and '%' can also end a key, as in .path/.
                if !has_word && matches!(ch, '+' | '*') {
                    break;
                }
                self.rest = chars.as_str();
                key.push(ch);
                if has_word {
                    key.push_str(&self.word()?);
                } else if self
                    .rest
                    .trim_start()
                    .starts_with(|c: char| c.is_ascii_digit())
                {
                    return Err("bad expression, please check expression syntax".into());
                }
            }
            return Ok(Expr::Key(key));
        }
        Ok(Expr::Input)
    }

    fn is_word(c: char) -> bool {
        !c.is_whitespace() && !".|!()[]{},:=?*+<>/%;\"'".contains(c)
    }

    fn word(&mut self) -> Result<String> {
        let n = self
            .rest
            .find(|c: char| !Self::is_word(c))
            .unwrap_or(self.rest.len());
        if n == 0 {
            return Err(self.error());
        }
        let (word, rest) = self.rest.split_at(n);
        self.rest = rest;
        Ok(word.into())
    }

    // Evaluate selectors against the input of the path. In .items[.index],
    // .index refers to a sibling of .items, not to an entry in the sequence.
    fn index(&mut self, base: Expr) -> Result<Expr> {
        self.expect("[")?;
        self.skip();
        if self.eat("]") {
            return Ok(Expr::Binary(
                "|".into(),
                Box::new(base),
                Box::new(Expr::Each),
            ));
        }
        if self.rest.starts_with("*]") {
            return Err("'*' expects 2 args but there is 1".into());
        }
        let start = if self.rest.starts_with(':') {
            None
        } else {
            Some(Box::new(self.expr(0)?))
        };
        self.skip();
        let base = Box::new(base);
        if self.eat(":") {
            self.skip();
            let end = if self.rest.starts_with(']') {
                None
            } else {
                Some(Box::new(self.expr(0)?))
            };
            self.expect("]")?;
            return Ok(Expr::Slice { base, start, end });
        }
        self.expect("]")?;
        Ok(Expr::Subscript(base, start.ok_or_else(|| self.error())?))
    }

    fn quoted(&mut self) -> Result<String> {
        let mut escaped = false;
        for (index, ch) in self.rest.char_indices().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            }
            if ch == '"' {
                let text = &self.rest[..=index];
                let value = serde_json::from_str(&text.replace("\\(", "\\\\("))
                    .map_err(|_| self.error())?;
                self.rest = &self.rest[index + 1..];
                return Ok(value);
            }
        }
        Err(self.error())
    }
}
