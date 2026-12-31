//! The expression syntax used by the configuration editor. A path is a
//! pipeline of traversals, also used to locate the targets of an update.
use super::{Result, node::Node};

pub(super) enum Expr {
    Input,
    Literal(Node),
    Variable(String),
    Binding {
        source: Box<Expr>,
        name: String,
        initial: Option<Box<Expr>>,
        body: Box<Expr>,
    },
    String(String),
    Key(String),
    Index(isize),
    Each,
    Descendants,
    Collect(Option<Box<Expr>>),
    Object(Vec<(Expr, Expr)>),
    Call(String, Vec<Expr>),
    Binary(&'static str, Box<Expr>, Box<Expr>),
}

struct Parser<'a> {
    rest: &'a str,
    depth: usize,
    steps: usize,
}

pub(super) fn parse(text: &str) -> Result<Expr> {
    let mut parser = Parser {
        rest: text,
        depth: 0,
        steps: 0,
    };
    let expr = parser.expr(0)?;
    parser.skip();
    if !parser.rest.is_empty() {
        return Err(parser.error());
    }
    Ok(expr)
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
                && self
                    .rest
                    .strip_prefix("as")
                    .is_some_and(|rest| rest.starts_with(char::is_whitespace))
            {
                self.eat("as");
                self.expect("$")?;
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
            if self.rest.starts_with(['.', '[']) {
                self.step()?;
                let rhs = if self.eat(".") {
                    self.field()?
                } else {
                    self.index()?
                };
                lhs = Expr::Binary("|", Box::new(lhs), Box::new(rhs));
                continue;
            }
            let Some((op, level)) = self.operator() else {
                break;
            };
            if level < minimum {
                break;
            }
            self.eat(op);
            if op == "//" && self.rest.starts_with('=') {
                return Err("'//' expects 2 args but there is 1".into());
            }
            let rhs = self.expr(level + 1)?;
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
            (",", 2),
            ("=", 3),
            ("or", 5),
            ("and", 6),
            (">", 7),
            ("<", 7),
            ("+", 8),
            ("-", 8),
            ("*+", 9),
            ("*?", 9),
            ("*n", 9),
            ("*", 9),
            ("/", 9),
            ("%", 9),
        ];
        OPS.iter()
            .copied()
            .find(|(op, _)| self.rest.starts_with(op))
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
            return Ok(Expr::Descendants);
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
            return Ok(Expr::Literal(value));
        }
        let name = self.word()?;
        if matches!(name.as_str(), "true" | "false" | "null") {
            return Ok(Expr::Literal(Node::plain(name)));
        }
        self.skip();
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
        Ok(Expr::Call(name, args))
    }

    fn field(&mut self) -> Result<Expr> {
        if self.rest.starts_with('"') {
            return Ok(Expr::Key(self.quoted()?));
        }
        if self.rest.starts_with('[') {
            return self.index();
        }
        if self.eat("*") {
            return Ok(Expr::Each);
        }
        if self.rest.starts_with(Self::is_word) {
            // Unquoted path components include punctuation such as '+'.
            // Arithmetic on a field requires a separating space.
            let mut key = self.word()?;
            while self.rest.starts_with(['+', '*']) && !self.rest.starts_with("+=") {
                let mut chars = self.rest.chars();
                let ch = chars.next().unwrap();
                if !chars.as_str().starts_with(Self::is_word) {
                    break;
                }
                self.rest = chars.as_str();
                key.push(ch);
                key.push_str(&self.word()?);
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

    fn index(&mut self) -> Result<Expr> {
        self.expect("[")?;
        self.skip();
        if self.eat("]") {
            return Ok(Expr::Each);
        }
        if self.rest.starts_with("*]") {
            return Err("'*' expects 2 args but there is 1".into());
        }
        let step = if self.rest.starts_with('"') {
            Expr::Key(self.quoted()?)
        } else {
            let word = self.word()?;
            Expr::Index(word.parse().map_err(|_| self.error())?)
        };
        self.expect("]")?;
        Ok(step)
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
