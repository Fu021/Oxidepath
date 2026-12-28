//! Update-oriented subset of yq expressions for proxy provider `override-expr`,
//! matching mihomo's `adapter/provider/override_expr.go`.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, HashSet},
    fmt::{self, Write as _},
    io,
};

use serde::{Deserialize, Deserializer, de::Error as _};
use serde_json::{Map, Number, Value};

use crate::{dns::domain::lower_simple, go_regexp::Regex};

use super::super::group::invalid;

mod number;

#[derive(Clone, Debug)]
pub(super) struct OverrideExpr {
    source: String,
    statements: Vec<Statement>,
}

impl<'de> Deserialize<'de> for OverrideExpr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let source = String::deserialize(deserializer)?;
        Self::parse(&source).map_err(D::Error::custom)
    }
}

impl OverrideExpr {
    pub(super) fn parse(source: &str) -> Result<Self, String> {
        let tokens = lex(source)?;
        let mut parser = Parser { tokens, pos: 0 };
        let statements = parser.parse()?;
        Ok(Self {
            source: source.to_owned(),
            statements,
        })
    }

    pub(super) fn source(&self) -> &str {
        &self.source
    }

    pub(super) fn apply(&self, mapping: &mut Map<String, Value>) -> io::Result<()> {
        let mut map = map_from_json(mapping);
        self.apply_map(&mut map).map_err(invalid)?;
        *mapping = map_to_json(map)?;
        Ok(())
    }

    fn apply_map(&self, mapping: &mut BTreeMap<String, Val>) -> Result<(), String> {
        for statement in &self.statements {
            statement.apply(mapping)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
enum Val {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Seq(Vec<Val>),
    Map(BTreeMap<String, Val>),
}

impl Val {
    fn from_json(value: &Value) -> Self {
        match value {
            Value::Null => Self::Null,
            Value::Bool(flag) => Self::Bool(*flag),
            Value::Number(number) => {
                if let Some(int) = number.as_i64() {
                    Self::Int(int)
                } else if let Some(uint) = number.as_u64() {
                    if let Ok(int) = i64::try_from(uint) {
                        Self::Int(int)
                    } else {
                        Self::Float(uint as f64)
                    }
                } else {
                    Self::Float(number.as_f64().unwrap_or(0.0))
                }
            }
            Value::String(text) => Self::Str(text.clone()),
            Value::Array(items) => Self::Seq(items.iter().map(Self::from_json).collect()),
            Value::Object(entries) => Self::Map(map_from_json(entries)),
        }
    }

    fn into_json(self) -> io::Result<Value> {
        Ok(match self {
            Self::Null => Value::Null,
            Self::Bool(flag) => Value::Bool(flag),
            Self::Int(int) => Value::Number(int.into()),
            Self::Float(float) => Number::from_f64(float)
                .map(Value::Number)
                .unwrap_or(Value::Null),
            Self::Str(text) => Value::String(text),
            Self::Seq(items) => Value::Array(
                items
                    .into_iter()
                    .map(Self::into_json)
                    .collect::<io::Result<Vec<_>>>()?,
            ),
            Self::Map(entries) => Value::Object(map_to_json(entries)?),
        })
    }

    fn is_scalar(&self) -> bool {
        matches!(
            self,
            Self::Null | Self::Bool(_) | Self::Int(_) | Self::Float(_) | Self::Str(_)
        )
    }

    fn is_truthy(&self) -> bool {
        !matches!(self, Self::Null | Self::Bool(false))
    }

    fn number(&self) -> Option<(f64, bool)> {
        match *self {
            Self::Int(int) => Some((int as f64, true)),
            Self::Float(float) => Some((float, false)),
            _ => None,
        }
    }

    fn type_name(&self) -> &'static str {
        match self {
            Self::Null => "!!null",
            Self::Bool(_) => "!!bool",
            Self::Int(_) => "!!int",
            Self::Float(_) => "!!float",
            Self::Str(_) => "!!str",
            Self::Seq(_) => "!!seq",
            Self::Map(_) => "!!map",
        }
    }

    fn sprint(&self) -> String {
        match self {
            Self::Null => "null".into(),
            Self::Bool(flag) => flag.to_string(),
            Self::Int(int) => int.to_string(),
            Self::Float(float) => number::format(*float),
            Self::Str(text) => text.clone(),
            Self::Seq(_) | Self::Map(_) => encode_yaml(self),
        }
    }
}

fn map_from_json(entries: &Map<String, Value>) -> BTreeMap<String, Val> {
    entries
        .iter()
        .map(|(key, value)| (key.clone(), Val::from_json(value)))
        .collect()
}

fn map_to_json(entries: BTreeMap<String, Val>) -> io::Result<Map<String, Value>> {
    let mut out = Map::with_capacity(entries.len());
    for (key, value) in entries {
        out.insert(key, value.into_json()?);
    }
    Ok(out)
}

fn encode_yaml(value: &Val) -> String {
    let mut out = String::new();
    write_yaml(&mut out, value, 0);
    if out.ends_with('\n') {
        out.pop();
    }
    out
}

fn write_yaml(out: &mut String, value: &Val, indent: usize) {
    match value {
        Val::Null => out.push_str("null"),
        Val::Bool(flag) => {
            let _ = write!(out, "{flag}");
        }
        Val::Int(int) => {
            let _ = write!(out, "{int}");
        }
        // tostring 使用 YAML 标量，插值和 join 则走 sprint。
        Val::Float(float) if float.is_nan() => out.push_str(".nan"),
        Val::Float(float) if *float == f64::INFINITY => out.push_str(".inf"),
        Val::Float(float) if *float == f64::NEG_INFINITY => out.push_str("-.inf"),
        Val::Float(float) => out.push_str(&number::format(*float)),
        Val::Str(text) => write_yaml_string(out, text),
        Val::Seq(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push('\n');
                    for _ in 0..indent {
                        out.push(' ');
                    }
                }
                match item {
                    Val::Seq(nested) if !nested.is_empty() => {
                        out.push_str("-\n");
                        for _ in 0..indent + 2 {
                            out.push(' ');
                        }
                        write_yaml(out, item, indent + 2);
                    }
                    Val::Map(nested) if !nested.is_empty() => {
                        out.push_str("- ");
                        write_yaml(out, item, indent + 2);
                    }
                    _ => {
                        out.push_str("- ");
                        write_yaml(out, item, indent + 2);
                    }
                }
            }
        }
        Val::Map(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            for (index, (key, item)) in entries.iter().enumerate() {
                if index > 0 {
                    out.push('\n');
                    for _ in 0..indent {
                        out.push(' ');
                    }
                }
                write_yaml_string(out, key);
                match item {
                    Val::Seq(nested) if !nested.is_empty() => {
                        out.push_str(":\n");
                        for _ in 0..indent + 2 {
                            out.push(' ');
                        }
                        write_yaml(out, item, indent + 2);
                    }
                    Val::Map(nested) if !nested.is_empty() => {
                        out.push_str(":\n");
                        for _ in 0..indent + 2 {
                            out.push(' ');
                        }
                        write_yaml(out, item, indent + 2);
                    }
                    _ => {
                        out.push_str(": ");
                        write_yaml(out, item, indent + 2);
                    }
                }
            }
        }
    }
}

fn write_yaml_string(out: &mut String, text: &str) {
    let needs_quote = text.is_empty()
        || text.trim() != text
        || matches!(
            text.to_ascii_lowercase().as_str(),
            "null" | "~" | "true" | "false" | "yes" | "no" | "on" | "off"
        )
        || text.parse::<f64>().is_ok()
        || text.chars().any(|ch| {
            ch.is_control()
                || matches!(
                    ch,
                    ':' | '#'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | ','
                        | '&'
                        | '*'
                        | '?'
                        | '|'
                        | '>'
                        | '\''
                        | '"'
                        | '%'
                        | '@'
                        | '`'
                        | '!'
                )
        });
    if !needs_quote {
        out.push_str(text);
        return;
    }
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    out.push('"');
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenKind {
    Eof,
    Dot,
    Ident,
    Str,
    Num,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Comma,
    Semicolon,
    Colon,
    Pipe,
    Assign,
    UpdateAssign,
    AddAssign,
    SubAssign,
    MulAssign,
    Plus,
    Minus,
    Mul,
    Div,
    Mod,
    Alt,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl TokenKind {
    fn is_assign(self) -> bool {
        matches!(
            self,
            Self::Assign | Self::UpdateAssign | Self::AddAssign | Self::SubAssign | Self::MulAssign
        )
    }
}

#[derive(Clone, Debug)]
struct Token {
    kind: TokenKind,
    text: String,
    pos: usize,
}

fn lex(source: &str) -> Result<Vec<Token>, String> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::with_capacity(16);
    let mut pos = 0;
    while pos < bytes.len() {
        let ch = bytes[pos];
        if (ch as char).is_whitespace() {
            pos += 1;
            continue;
        }
        if ch == b'#' {
            break;
        }
        let start = pos;
        match ch {
            b'.' => {
                tokens.push(Token {
                    kind: TokenKind::Dot,
                    text: ".".into(),
                    pos,
                });
                pos += 1;
            }
            b'(' => {
                tokens.push(Token {
                    kind: TokenKind::LParen,
                    text: "(".into(),
                    pos,
                });
                pos += 1;
            }
            b')' => {
                tokens.push(Token {
                    kind: TokenKind::RParen,
                    text: ")".into(),
                    pos,
                });
                pos += 1;
            }
            b'[' => {
                tokens.push(Token {
                    kind: TokenKind::LBracket,
                    text: "[".into(),
                    pos,
                });
                pos += 1;
            }
            b']' => {
                tokens.push(Token {
                    kind: TokenKind::RBracket,
                    text: "]".into(),
                    pos,
                });
                pos += 1;
            }
            b'{' => {
                tokens.push(Token {
                    kind: TokenKind::LBrace,
                    text: "{".into(),
                    pos,
                });
                pos += 1;
            }
            b'}' => {
                tokens.push(Token {
                    kind: TokenKind::RBrace,
                    text: "}".into(),
                    pos,
                });
                pos += 1;
            }
            b',' => {
                tokens.push(Token {
                    kind: TokenKind::Comma,
                    text: ",".into(),
                    pos,
                });
                pos += 1;
            }
            b';' => {
                tokens.push(Token {
                    kind: TokenKind::Semicolon,
                    text: ";".into(),
                    pos,
                });
                pos += 1;
            }
            b':' => {
                tokens.push(Token {
                    kind: TokenKind::Colon,
                    text: ":".into(),
                    pos,
                });
                pos += 1;
            }
            b'|' => {
                if bytes.get(pos + 1) == Some(&b'=') {
                    tokens.push(Token {
                        kind: TokenKind::UpdateAssign,
                        text: "|=".into(),
                        pos,
                    });
                    pos += 2;
                } else {
                    tokens.push(Token {
                        kind: TokenKind::Pipe,
                        text: "|".into(),
                        pos,
                    });
                    pos += 1;
                }
            }
            b'+' => {
                let (kind, width) = if bytes.get(pos + 1) == Some(&b'=') {
                    (TokenKind::AddAssign, 2)
                } else {
                    (TokenKind::Plus, 1)
                };
                tokens.push(Token {
                    kind,
                    text: source[pos..pos + width].into(),
                    pos,
                });
                pos += width;
            }
            b'-' => {
                let (kind, width) = if bytes.get(pos + 1) == Some(&b'=') {
                    (TokenKind::SubAssign, 2)
                } else {
                    (TokenKind::Minus, 1)
                };
                tokens.push(Token {
                    kind,
                    text: source[pos..pos + width].into(),
                    pos,
                });
                pos += width;
            }
            b'*' => {
                let (kind, width) = if bytes.get(pos + 1) == Some(&b'=') {
                    (TokenKind::MulAssign, 2)
                } else {
                    (TokenKind::Mul, 1)
                };
                tokens.push(Token {
                    kind,
                    text: source[pos..pos + width].into(),
                    pos,
                });
                pos += width;
            }
            b'/' => {
                let (kind, width) = if bytes.get(pos + 1) == Some(&b'/') {
                    (TokenKind::Alt, 2)
                } else {
                    (TokenKind::Div, 1)
                };
                tokens.push(Token {
                    kind,
                    text: source[pos..pos + width].into(),
                    pos,
                });
                pos += width;
            }
            b'%' => {
                tokens.push(Token {
                    kind: TokenKind::Mod,
                    text: "%".into(),
                    pos,
                });
                pos += 1;
            }
            b'=' => {
                let (kind, width) = if bytes.get(pos + 1) == Some(&b'=') {
                    (TokenKind::Eq, 2)
                } else {
                    (TokenKind::Assign, 1)
                };
                tokens.push(Token {
                    kind,
                    text: source[pos..pos + width].into(),
                    pos,
                });
                pos += width;
            }
            b'!' => {
                if bytes.get(pos + 1) != Some(&b'=') {
                    return Err(format!("unexpected '!' at column {}", pos + 1));
                }
                tokens.push(Token {
                    kind: TokenKind::Ne,
                    text: "!=".into(),
                    pos,
                });
                pos += 2;
            }
            b'<' | b'>' => {
                let (kind, width) = match (ch, bytes.get(pos + 1) == Some(&b'=')) {
                    (b'<', true) => (TokenKind::Le, 2),
                    (b'<', false) => (TokenKind::Lt, 1),
                    (b'>', true) => (TokenKind::Ge, 2),
                    _ => (TokenKind::Gt, 1),
                };
                tokens.push(Token {
                    kind,
                    text: source[pos..pos + width].into(),
                    pos,
                });
                pos += width;
            }
            b'"' => {
                let (value, next) = scan_string(source, pos)?;
                tokens.push(Token {
                    kind: TokenKind::Str,
                    text: value.into(),
                    pos,
                });
                pos = next;
            }
            b'~' => {
                tokens.push(Token {
                    kind: TokenKind::Ident,
                    text: "~".into(),
                    pos,
                });
                pos += 1;
            }
            b'0'..=b'9' => {
                pos = scan_number(bytes, pos);
                tokens.push(Token {
                    kind: TokenKind::Num,
                    text: source[start..pos].into(),
                    pos: start,
                });
            }
            _ => {
                let first = source[pos..].chars().next().unwrap();
                if is_ident_start(first) {
                    pos += first.len_utf8();
                    while let Some(next) = source[pos..].chars().next() {
                        if !is_ident_part(next) {
                            break;
                        }
                        pos += next.len_utf8();
                    }
                    tokens.push(Token {
                        kind: TokenKind::Ident,
                        text: source[start..pos].into(),
                        pos: start,
                    });
                } else {
                    return Err(format!("unexpected {:?} at column {}", first, pos + 1));
                }
            }
        }
    }
    tokens.push(Token {
        kind: TokenKind::Eof,
        text: String::new(),
        pos: bytes.len(),
    });
    Ok(tokens)
}

fn scan_string(source: &str, start: usize) -> Result<(&str, usize), String> {
    let bytes = source.as_bytes();
    let mut pos = start + 1;
    while pos < bytes.len() {
        if bytes[pos] == b'\\' {
            pos += 2;
            continue;
        }
        if bytes[pos] == b'"' {
            return Ok((&source[start + 1..pos], pos + 1));
        }
        pos += 1;
    }
    Err(format!("unterminated string at column {}", start + 1))
}

fn decode_string(raw: &str, column: usize) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut pos = 0;
    while pos < bytes.len() {
        if bytes[pos] != b'\\' {
            let ch = raw[pos..].chars().next().unwrap();
            out.push(ch);
            pos += ch.len_utf8();
            continue;
        }
        if pos + 1 >= bytes.len() {
            return Err(format!("invalid string escape at column {}", column + pos));
        }
        pos += 1;
        match bytes[pos] {
            b'"' => {
                out.push('"');
                pos += 1;
            }
            b'n' => {
                out.push('\n');
                pos += 1;
            }
            b'\\' => {
                out.push('\\');
                pos += 1;
            }
            _ => {
                out.push('\\');
                let ch = raw[pos..].chars().next().unwrap();
                out.push(ch);
                pos += ch.len_utf8();
            }
        }
    }
    Ok(out)
}

fn scan_number(bytes: &[u8], mut pos: usize) -> usize {
    if pos + 2 <= bytes.len() && bytes[pos] == b'0' && matches!(bytes[pos + 1], b'x' | b'X') {
        pos += 2;
        while pos < bytes.len() && bytes[pos].is_ascii_hexdigit() {
            pos += 1;
        }
        return pos;
    }
    while pos < bytes.len() && bytes[pos].is_ascii_digit() {
        pos += 1;
    }
    if bytes.get(pos) == Some(&b'.') {
        pos += 1;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
    }
    if matches!(bytes.get(pos), Some(b'e' | b'E')) {
        pos += 1;
        if matches!(bytes.get(pos), Some(b'+' | b'-')) {
            pos += 1;
        }
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
    }
    pos
}

fn is_ident_start(ch: char) -> bool {
    ch == '_' || ch.is_alphabetic()
}

fn is_ident_part(ch: char) -> bool {
    ch == '_' || ch == '-' || ch.is_alphanumeric()
}

#[derive(Clone, Debug)]
enum PathSegment {
    Field(String),
    Index(isize),
    Wildcard,
}

#[derive(Clone, Debug, Default)]
struct Path {
    segments: Vec<PathSegment>,
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_char('.')?;
        for (index, segment) in self.segments.iter().enumerate() {
            match segment {
                PathSegment::Field(key) => {
                    if index > 0 {
                        f.write_char('.')?;
                    }
                    f.write_str(key)?;
                }
                PathSegment::Index(idx) => write!(f, "[{idx}]")?,
                PathSegment::Wildcard => f.write_str("[]")?,
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
enum TargetStage {
    Path(Path),
    Select(Expr),
}

#[derive(Clone, Debug)]
enum Statement {
    Assign {
        path: Path,
        target: Option<Vec<TargetStage>>,
        op: TokenKind,
        value: Expr,
    },
    Delete(Vec<Path>),
    Filter(Expr),
}

#[derive(Clone, Debug)]
enum StringPart {
    Literal(String),
    Expr(Expr),
}

#[derive(Clone, Debug)]
enum Expr {
    Literal(Val),
    StringInterp(Vec<StringPart>),
    Path(Path),
    Array(Vec<Expr>),
    Map(Vec<(String, Expr)>),
    Pipeline(Vec<Expr>),
    Union(Vec<Expr>),
    Binary {
        op: String,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    ValueUpdate {
        path: Path,
        op: TokenKind,
        value: Box<Expr>,
    },
    Func {
        name: String,
        args: Vec<Expr>,
    },
    StreamFunc {
        name: String,
        args: Vec<Expr>,
    },
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn parse(&mut self) -> Result<Vec<Statement>, String> {
        if self.peek().kind == TokenKind::Eof {
            return Err("expression is empty".into());
        }
        let mut statements = Vec::new();
        loop {
            statements.push(self.parse_statement()?);
            if !self.eat(TokenKind::Pipe) {
                break;
            }
            if self.peek().kind == TokenKind::Eof {
                return Err(self.error(self.peek(), "expected expression after pipe"));
            }
        }
        if self.peek().kind != TokenKind::Eof {
            let token = self.peek().clone();
            return Err(self.error(&token, &format!("unexpected {:?}", token.text)));
        }
        Ok(statements)
    }

    fn parse_statement(&mut self) -> Result<Statement, String> {
        if self.peek_ident("del") {
            self.next();
            self.expect(TokenKind::LParen, "expected '(' after del")?;
            let mut paths = Vec::new();
            loop {
                paths.push(self.parse_path()?);
                if !self.eat(TokenKind::Comma) {
                    break;
                }
            }
            self.expect(TokenKind::RParen, "expected ')' after del arguments")?;
            for path in &paths {
                if path.segments.is_empty() {
                    return Err(self.error(
                        self.peek(),
                        "del(.) cannot be represented by a mapping override",
                    ));
                }
            }
            return Ok(Statement::Delete(paths));
        }
        if !self.starts_assignment() {
            return Ok(Statement::Filter(self.parse_union(true)?));
        }
        let (path, target) = if self.peek().kind == TokenKind::LParen {
            (Path::default(), Some(self.parse_assignment_target()?))
        } else {
            (self.parse_path()?, None)
        };
        let op = self.next();
        if !op.kind.is_assign() {
            return Err(self.error(&op, "expected assignment operator after path"));
        }
        let value = self.parse_value(false)?;
        Ok(Statement::Assign {
            path,
            target,
            op: op.kind,
            value,
        })
    }

    fn starts_assignment(&mut self) -> bool {
        let start = self.pos;
        if self.peek().kind == TokenKind::Dot {
            let ok = self.parse_path().is_ok() && self.peek().kind.is_assign();
            self.pos = start;
            return ok;
        }
        if self.peek().kind != TokenKind::LParen {
            return false;
        }
        let mut depth = 0usize;
        for pos in start..self.tokens.len() {
            match self.tokens[pos].kind {
                TokenKind::LParen => depth += 1,
                TokenKind::RParen => {
                    depth -= 1;
                    if depth == 0 {
                        return self
                            .tokens
                            .get(pos + 1)
                            .is_some_and(|token| token.kind.is_assign());
                    }
                }
                _ => {}
            }
        }
        false
    }

    fn parse_assignment_target(&mut self) -> Result<Vec<TargetStage>, String> {
        self.expect(TokenKind::LParen, "expected '('")?;
        let mut stages = Vec::new();
        loop {
            if self.peek_ident("select") {
                self.next();
                self.expect(TokenKind::LParen, "expected '(' after select")?;
                let condition = self.parse_value(true)?;
                self.expect(TokenKind::RParen, "expected ')' after select condition")?;
                stages.push(TargetStage::Select(condition));
            } else {
                stages.push(TargetStage::Path(self.parse_path()?));
            }
            if !self.eat(TokenKind::Pipe) {
                break;
            }
        }
        self.expect(TokenKind::RParen, "expected ')' after assignment path")?;
        if stages
            .iter()
            .any(|stage| matches!(stage, TargetStage::Path(_)))
        {
            Ok(stages)
        } else {
            Err(self.error(self.peek(), "conditional assignment must select a path"))
        }
    }

    fn parse_path(&mut self) -> Result<Path, String> {
        self.expect(TokenKind::Dot, "expected path starting with '.'")?;
        let mut segments = Vec::new();
        if matches!(self.peek().kind, TokenKind::Ident | TokenKind::Str) {
            let token = self.next();
            segments.push(PathSegment::Field(self.path_field(&token)?));
        }
        loop {
            match self.peek().kind {
                TokenKind::Dot => {
                    self.next();
                    let token = self.next();
                    if !matches!(token.kind, TokenKind::Ident | TokenKind::Str) {
                        return Err(self.error(&token, "expected field name after '.'"));
                    }
                    segments.push(PathSegment::Field(self.path_field(&token)?));
                }
                TokenKind::LBracket => {
                    self.next();
                    if self.eat(TokenKind::RBracket) {
                        segments.push(PathSegment::Wildcard);
                        continue;
                    }
                    let token = self.next();
                    match token.kind {
                        TokenKind::Str | TokenKind::Ident => {
                            segments.push(PathSegment::Field(self.path_field(&token)?));
                        }
                        TokenKind::Num | TokenKind::Minus => {
                            let mut text = token.text.clone();
                            if token.kind == TokenKind::Minus {
                                let num =
                                    self.expect(TokenKind::Num, "expected array index after '-'")?;
                                text.push_str(&num.text);
                            }
                            let idx = text.parse::<isize>().map_err(|_| {
                                self.error(&token, &format!("invalid array index {text:?}"))
                            })?;
                            segments.push(PathSegment::Index(idx));
                        }
                        _ => return Err(self.error(&token, "expected field name or array index")),
                    }
                    self.expect(TokenKind::RBracket, "expected ']' after path index")?;
                }
                _ => return Ok(Path { segments }),
            }
        }
    }

    fn path_field(&self, token: &Token) -> Result<String, String> {
        if token.kind == TokenKind::Ident {
            Ok(token.text.clone())
        } else {
            decode_string(&token.text, token.pos + 1).map_err(|err| self.error(token, &err))
        }
    }

    fn parse_value(&mut self, allow_low: bool) -> Result<Expr, String> {
        let first = match self.try_parse_value_update()? {
            Some(expr) => expr,
            None if allow_low => self.parse_or()?,
            None => self.parse_alt()?,
        };
        if !allow_low || self.peek().kind != TokenKind::Pipe {
            return Ok(first);
        }
        let mut stages = vec![first];
        while self.eat(TokenKind::Pipe) {
            let stage = match self.try_parse_value_update()? {
                Some(expr) => expr,
                None => self.parse_or()?,
            };
            stages.push(stage);
        }
        Ok(Expr::Pipeline(stages))
    }

    fn try_parse_value_update(&mut self) -> Result<Option<Expr>, String> {
        if self.peek().kind != TokenKind::Dot {
            return Ok(None);
        }
        let start = self.pos;
        let Ok(path) = self.parse_path() else {
            self.pos = start;
            return Ok(None);
        };
        if !self.peek().kind.is_assign() {
            self.pos = start;
            return Ok(None);
        }
        let op = self.next();
        let value = self.parse_value(false)?;
        Ok(Some(Expr::ValueUpdate {
            path,
            op: op.kind,
            value: Box::new(value),
        }))
    }

    fn parse_union(&mut self, allow_low: bool) -> Result<Expr, String> {
        let first = self.parse_value(allow_low)?;
        if self.peek().kind != TokenKind::Comma {
            return Ok(first);
        }
        let mut values = vec![first];
        while self.eat(TokenKind::Comma) {
            values.push(self.parse_value(allow_low)?);
        }
        Ok(Expr::Union(values))
    }

    fn parse_or(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_and()?;
        while self.peek_ident("or") {
            let op = self.next().text;
            let right = self.parse_and()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_alt()?;
        while self.peek_ident("and") {
            let op = self.next().text;
            let right = self.parse_alt()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_alt(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_comparison()?;
        while self.eat(TokenKind::Alt) {
            let right = self.parse_comparison()?;
            left = Expr::Binary {
                op: "//".into(),
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_comparison(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_additive()?;
        while matches!(
            self.peek().kind,
            TokenKind::Eq
                | TokenKind::Ne
                | TokenKind::Lt
                | TokenKind::Le
                | TokenKind::Gt
                | TokenKind::Ge
        ) {
            let op = self.next().text;
            let right = self.parse_additive()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_additive(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_multiplicative()?;
        while matches!(self.peek().kind, TokenKind::Plus | TokenKind::Minus) {
            let op = self.next().text;
            let right = self.parse_multiplicative()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_multiplicative(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_unary()?;
        while matches!(
            self.peek().kind,
            TokenKind::Mul | TokenKind::Div | TokenKind::Mod
        ) {
            let op = self.next().text;
            let right = self.parse_unary()?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, String> {
        if self.peek().kind == TokenKind::Minus {
            let minus = self.next();
            let mut number = self.next();
            if number.kind != TokenKind::Num {
                return Err(self.error(&minus, "unary '-' is only supported for number literals"));
            }
            number.text.insert(0, '-');
            return self.parse_number(&number);
        }
        self.parse_primary()
    }

    fn parse_number(&self, token: &Token) -> Result<Expr, String> {
        if token.text.contains(['.', 'e', 'E']) {
            let value = token
                .text
                .parse::<f64>()
                .map_err(|_| self.error(token, &format!("invalid number {:?}", token.text)))?;
            return Ok(Expr::Literal(Val::Float(value)));
        }
        let (radix, slice) = if let Some(rest) = token
            .text
            .strip_prefix("0x")
            .or_else(|| token.text.strip_prefix("0X"))
        {
            (16, rest)
        } else {
            (10, token.text.as_str())
        };
        let value = i64::from_str_radix(slice, radix)
            .map_err(|_| self.error(token, &format!("invalid number {:?}", token.text)))?;
        Ok(Expr::Literal(Val::Int(value)))
    }

    fn parse_string(&self, token: &Token) -> Result<Expr, String> {
        let raw = token.text.as_str();
        let bytes = raw.as_bytes();
        let mut parts = Vec::new();
        let mut literal_start = 0;
        let mut pos = 0;
        while pos < bytes.len() {
            if bytes[pos] != b'\\' || pos + 1 >= bytes.len() {
                pos += 1;
                continue;
            }
            if bytes[pos + 1] == b'\\' {
                pos += 2;
                continue;
            }
            if bytes[pos + 1] != b'(' {
                pos += 2;
                continue;
            }
            let literal = decode_string(&raw[literal_start..pos], token.pos + 1 + literal_start)?;
            if !literal.is_empty() {
                parts.push(StringPart::Literal(literal));
            }
            let expr_start = pos + 2;
            let expr_end =
                find_interpolation_end(raw, expr_start).map_err(|err| self.error(token, &err))?;
            let expr_source = raw[expr_start..expr_end].replace("\\\"", "\"");
            let expr = parse_value_expr(&expr_source)
                .map_err(|err| self.error(token, &format!("invalid interpolation: {err}")))?;
            parts.push(StringPart::Expr(expr));
            pos = expr_end + 1;
            literal_start = pos;
        }
        let tail = decode_string(&raw[literal_start..], token.pos + 1 + literal_start)?;
        if parts.is_empty() {
            return Ok(Expr::Literal(Val::Str(tail)));
        }
        if !tail.is_empty() {
            parts.push(StringPart::Literal(tail));
        }
        Ok(Expr::StringInterp(parts))
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        let token = self.next();
        match token.kind {
            TokenKind::Dot => {
                self.pos -= 1;
                Ok(Expr::Path(self.parse_path()?))
            }
            TokenKind::Str => self.parse_string(&token),
            TokenKind::Num => self.parse_number(&token),
            TokenKind::LParen => {
                let value = self.parse_union(true)?;
                self.expect(TokenKind::RParen, "expected ')'")?;
                Ok(value)
            }
            TokenKind::LBracket => {
                let mut values = Vec::new();
                if self.eat(TokenKind::RBracket) {
                    return Ok(Expr::Array(values));
                }
                loop {
                    values.push(self.parse_value(true)?);
                    if !self.eat(TokenKind::Comma) {
                        break;
                    }
                }
                self.expect(TokenKind::RBracket, "expected ']' after array")?;
                Ok(Expr::Array(values))
            }
            TokenKind::LBrace => {
                let mut entries = Vec::new();
                if self.eat(TokenKind::RBrace) {
                    return Ok(Expr::Map(entries));
                }
                loop {
                    let key = self.next();
                    if key.kind != TokenKind::Str {
                        return Err(self.error(&key, "expected quoted map key"));
                    }
                    self.expect(TokenKind::Colon, "expected ':' after map key")?;
                    let key_value = decode_string(&key.text, key.pos + 1)?;
                    let value = self.parse_value(true)?;
                    entries.push((key_value, value));
                    if !self.eat(TokenKind::Comma) {
                        break;
                    }
                }
                self.expect(TokenKind::RBrace, "expected '}' after map")?;
                Ok(Expr::Map(entries))
            }
            TokenKind::Ident => {
                match token.text.as_str() {
                    "true" => return Ok(Expr::Literal(Val::Bool(true))),
                    "false" => return Ok(Expr::Literal(Val::Bool(false))),
                    "null" | "~" => return Ok(Expr::Literal(Val::Null)),
                    _ => {}
                }
                let mut args = Vec::new();
                if self.eat(TokenKind::LParen) && !self.eat(TokenKind::RParen) {
                    loop {
                        args.push(self.parse_value(true)?);
                        if !self.eat(TokenKind::Comma) && !self.eat(TokenKind::Semicolon) {
                            break;
                        }
                    }
                    self.expect(TokenKind::RParen, "expected ')' after function arguments")?;
                }
                if !is_function(&token.text) {
                    return Err(self.error(&token, &format!("unknown function {:?}", token.text)));
                }
                if is_stream_function(&token.text) {
                    Ok(Expr::StreamFunc {
                        name: token.text,
                        args,
                    })
                } else {
                    Ok(Expr::Func {
                        name: token.text,
                        args,
                    })
                }
            }
            _ => Err(self.error(&token, "expected value")),
        }
    }

    fn peek(&self) -> &Token {
        &self.tokens[self.pos]
    }

    fn next(&mut self) -> Token {
        let token = self.tokens[self.pos].clone();
        if token.kind != TokenKind::Eof {
            self.pos += 1;
        }
        token
    }

    fn eat(&mut self, kind: TokenKind) -> bool {
        if self.peek().kind != kind {
            return false;
        }
        self.next();
        true
    }

    fn expect(&mut self, kind: TokenKind, message: &str) -> Result<Token, String> {
        let token = self.next();
        if token.kind != kind {
            return Err(self.error(&token, message));
        }
        Ok(token)
    }

    fn peek_ident(&self, value: &str) -> bool {
        let token = self.peek();
        token.kind == TokenKind::Ident && token.text == value
    }

    fn error(&self, token: &Token, message: &str) -> String {
        format!("column {}: {message}", token.pos + 1)
    }
}

fn find_interpolation_end(raw: &str, start: usize) -> Result<usize, String> {
    let bytes = raw.as_bytes();
    let mut depth = 0usize;
    let mut pos = start;
    while pos < bytes.len() {
        match bytes[pos] {
            b'\\' => pos += 2,
            b'"' => {
                pos += 1;
                while pos < bytes.len() {
                    if bytes[pos] == b'\\' {
                        pos += 2;
                        continue;
                    }
                    if bytes[pos] == b'"' {
                        pos += 1;
                        break;
                    }
                    pos += 1;
                }
            }
            b'(' => {
                depth += 1;
                pos += 1;
            }
            b')' => {
                if depth == 0 {
                    return Ok(pos);
                }
                depth -= 1;
                pos += 1;
            }
            _ => pos += 1,
        }
    }
    Err("unterminated interpolation".into())
}

fn parse_value_expr(source: &str) -> Result<Expr, String> {
    let tokens = lex(source)?;
    let mut parser = Parser { tokens, pos: 0 };
    let expr = parser.parse_union(true)?;
    if parser.peek().kind != TokenKind::Eof {
        let token = parser.peek().clone();
        return Err(parser.error(&token, &format!("unexpected {:?}", token.text)));
    }
    Ok(expr)
}

fn is_function(name: &str) -> bool {
    matches!(
        name,
        "length"
            | "type"
            | "keys"
            | "has"
            | "contains"
            | "select"
            | "sub"
            | "test"
            | "split"
            | "join"
            | "upcase"
            | "downcase"
            | "trim"
            | "tostring"
            | "tonumber"
            | "not"
            | "reverse"
            | "sort"
            | "unique"
            | "flatten"
            | "any"
            | "all"
            | "map"
            | "map_values"
            | "filter"
            | "to_entries"
            | "from_entries"
            | "with_entries"
            | "any_c"
            | "all_c"
    )
}

fn is_stream_function(name: &str) -> bool {
    matches!(
        name,
        "map"
            | "map_values"
            | "filter"
            | "to_entries"
            | "from_entries"
            | "with_entries"
            | "any_c"
            | "all_c"
    )
}

struct TargetSelection {
    value: Val,
    path: Vec<PathSegment>,
}

fn resolve_target(stages: &[TargetStage], root: &Val) -> Result<Vec<TargetSelection>, String> {
    let mut selections = vec![TargetSelection {
        value: root.clone(),
        path: Vec::new(),
    }];
    for stage in stages {
        match stage {
            TargetStage::Path(path) => {
                let mut next = Vec::with_capacity(selections.len());
                for selection in selections {
                    expand_target_path(selection, &path.segments, &mut next);
                }
                selections = next;
            }
            TargetStage::Select(condition) => {
                let mut next = Vec::new();
                for selection in selections {
                    let matches = eval_stream(condition, &selection.value)?;
                    if matches.iter().any(Val::is_truthy) {
                        next.push(selection);
                    }
                }
                selections = next;
            }
        }
    }
    Ok(selections)
}

fn expand_target_path(
    selection: TargetSelection,
    path: &[PathSegment],
    out: &mut Vec<TargetSelection>,
) {
    let Some((first, rest)) = path.split_first() else {
        out.push(selection);
        return;
    };
    let with_segment = |segment: PathSegment| {
        let mut next = selection.path.clone();
        next.push(segment);
        next
    };
    match first {
        PathSegment::Field(key) => match &selection.value {
            Val::Null => expand_target_path(
                TargetSelection {
                    value: Val::Null,
                    path: with_segment(first.clone()),
                },
                rest,
                out,
            ),
            Val::Map(map) => {
                let value = map.get(key).cloned().unwrap_or(Val::Null);
                expand_target_path(
                    TargetSelection {
                        value,
                        path: with_segment(first.clone()),
                    },
                    rest,
                    out,
                );
            }
            _ => {}
        },
        PathSegment::Index(idx) => match &selection.value {
            Val::Null => expand_target_path(
                TargetSelection {
                    value: Val::Null,
                    path: with_segment(first.clone()),
                },
                rest,
                out,
            ),
            Val::Seq(items) => {
                let mut index = *idx;
                if index < 0 {
                    index += items.len() as isize;
                }
                if index < 0 {
                    return;
                }
                let value = items.get(index as usize).cloned().unwrap_or(Val::Null);
                expand_target_path(
                    TargetSelection {
                        value,
                        path: with_segment(PathSegment::Index(index)),
                    },
                    rest,
                    out,
                );
            }
            _ => {}
        },
        PathSegment::Wildcard => match &selection.value {
            Val::Seq(items) => {
                for (index, item) in items.iter().enumerate() {
                    expand_target_path(
                        TargetSelection {
                            value: item.clone(),
                            path: with_segment(PathSegment::Index(index as isize)),
                        },
                        rest,
                        out,
                    );
                }
            }
            Val::Map(map) => {
                for (key, item) in map {
                    expand_target_path(
                        TargetSelection {
                            value: item.clone(),
                            path: with_segment(PathSegment::Field(key.clone())),
                        },
                        rest,
                        out,
                    );
                }
            }
            _ => {}
        },
    }
}

impl Statement {
    fn apply(&self, mapping: &mut BTreeMap<String, Val>) -> Result<(), String> {
        match self {
            Self::Filter(expr) => {
                let root = Val::Map(mapping.clone());
                let Some(value) = eval_single(expr, &root)? else {
                    return Err(
                        "filter expression produced no result; a mapping is required".into(),
                    );
                };
                let Val::Map(result) = value else {
                    return Err(format!(
                        "filter expression must produce a mapping, got {}",
                        value.type_name()
                    ));
                };
                *mapping = result;
                Ok(())
            }
            Self::Delete(paths) => {
                let slices = paths
                    .iter()
                    .map(|path| path.segments.as_slice())
                    .collect::<Vec<_>>();
                let updated = delete_paths(Val::Map(std::mem::take(mapping)), &slices);
                let Val::Map(result) = updated else {
                    return Err("root expression must produce a mapping".into());
                };
                *mapping = result;
                Ok(())
            }
            Self::Assign {
                path,
                target,
                op,
                value,
            } => {
                let root = Val::Map(mapping.clone());
                let rhs = if *op == TokenKind::UpdateAssign {
                    None
                } else {
                    let Some(evaluated) = eval_single(value, &root)? else {
                        return Ok(());
                    };
                    Some(evaluated)
                };
                let updater = |old: Val| -> Result<Val, String> {
                    match *op {
                        TokenKind::Assign => Ok(rhs.clone().unwrap()),
                        TokenKind::UpdateAssign => Ok(eval_single(value, &old)?.unwrap_or(old)),
                        TokenKind::AddAssign => eval_binary("+", &old, rhs.as_ref().unwrap()),
                        TokenKind::SubAssign => eval_binary("-", &old, rhs.as_ref().unwrap()),
                        TokenKind::MulAssign => eval_binary("*", &old, rhs.as_ref().unwrap()),
                        _ => unreachable!(),
                    }
                };
                if let Some(stages) = target {
                    let selections = resolve_target(stages, &root)?;
                    let mut current = Val::Map(std::mem::take(mapping));
                    for selection in selections {
                        current = update_path(current, &selection.path, &updater)
                            .map_err(|err| format!("update selected path: {err}"))?;
                        if !matches!(current, Val::Map(_)) {
                            return Err(format!(
                                "root expression must produce a mapping, got {}",
                                current.type_name()
                            ));
                        }
                    }
                    if let Val::Map(result) = current {
                        *mapping = result;
                    }
                    return Ok(());
                }
                let updated =
                    update_path(Val::Map(std::mem::take(mapping)), &path.segments, &updater)
                        .map_err(|err| format!("update {path}: {err}"))?;
                let Val::Map(result) = updated else {
                    return Err(format!(
                        "root expression must produce a mapping, got {}",
                        updated.type_name()
                    ));
                };
                *mapping = result;
                Ok(())
            }
        }
    }
}

fn delete_paths(node: Val, paths: &[&[PathSegment]]) -> Val {
    match node {
        Val::Map(mut map) => {
            let keys = map.keys().cloned().collect::<Vec<_>>();
            for key in keys {
                let mut remove = false;
                let mut tails = Vec::new();
                for path in paths {
                    let Some((first, rest)) = path.split_first() else {
                        continue;
                    };
                    let matches_key = matches!(first, PathSegment::Wildcard)
                        || matches!(first, PathSegment::Field(name) if name == &key);
                    if !matches_key {
                        continue;
                    }
                    if rest.is_empty() {
                        remove = true;
                        break;
                    }
                    tails.push(rest);
                }
                if remove {
                    map.remove(&key);
                } else if !tails.is_empty()
                    && let Some(child) = map.remove(&key)
                {
                    map.insert(key, delete_paths(child, &tails));
                }
            }
            Val::Map(map)
        }
        Val::Seq(items) => {
            let len = items.len();
            let mut remove = vec![false; len];
            let mut tails: Vec<Vec<&[PathSegment]>> = vec![Vec::new(); len];
            for path in paths {
                let Some((first, rest)) = path.split_first() else {
                    continue;
                };
                let mut indexes = Vec::new();
                match first {
                    PathSegment::Wildcard => indexes.extend(0..len),
                    PathSegment::Index(idx) => {
                        let mut index = *idx;
                        if index < 0 {
                            index += len as isize;
                        }
                        if index >= 0 && (index as usize) < len {
                            indexes.push(index as usize);
                        }
                    }
                    PathSegment::Field(_) => continue,
                }
                for index in indexes {
                    if rest.is_empty() {
                        remove[index] = true;
                    } else {
                        tails[index].push(rest);
                    }
                }
            }
            let mut out = Vec::with_capacity(len);
            for (index, mut child) in items.into_iter().enumerate() {
                if remove[index] {
                    continue;
                }
                if !tails[index].is_empty() {
                    child = delete_paths(child, &tails[index]);
                }
                out.push(child);
            }
            Val::Seq(out)
        }
        other => other,
    }
}

fn update_path(
    node: Val,
    path: &[PathSegment],
    updater: &dyn Fn(Val) -> Result<Val, String>,
) -> Result<Val, String> {
    let Some((first, rest)) = path.split_first() else {
        return updater(node);
    };
    match first {
        PathSegment::Field(key) => {
            let mut map = match node {
                Val::Null => BTreeMap::new(),
                Val::Map(map) => map,
                other => return Ok(other),
            };
            let existing = map.remove(key).unwrap_or(Val::Null);
            let updated = update_path(existing, rest, updater)?;
            map.insert(key.clone(), updated);
            Ok(Val::Map(map))
        }
        PathSegment::Index(idx) => {
            let mut seq = match node {
                Val::Null => Vec::new(),
                Val::Seq(seq) => seq,
                other => return Ok(other),
            };
            let mut index = *idx;
            if index < 0 {
                index += seq.len() as isize;
            }
            if index < 0 {
                return Err(format!("array index {idx} is out of range"));
            }
            let index = index as usize;
            if seq.len() <= index {
                seq.resize(index + 1, Val::Null);
            }
            let existing = std::mem::replace(&mut seq[index], Val::Null);
            seq[index] = update_path(existing, rest, updater)?;
            Ok(Val::Seq(seq))
        }
        PathSegment::Wildcard => match node {
            Val::Seq(mut seq) => {
                for item in &mut seq {
                    let current = std::mem::replace(item, Val::Null);
                    *item = update_path(current, rest, updater)?;
                }
                Ok(Val::Seq(seq))
            }
            Val::Map(mut map) => {
                let keys = map.keys().cloned().collect::<Vec<_>>();
                for key in keys {
                    if let Some(item) = map.remove(&key) {
                        map.insert(key, update_path(item, rest, updater)?);
                    }
                }
                Ok(Val::Map(map))
            }
            other => Ok(other),
        },
    }
}

fn eval_single(expr: &Expr, input: &Val) -> Result<Option<Val>, String> {
    let mut values = eval_stream(expr, input)?;
    match values.len() {
        0 => Ok(None),
        1 => Ok(values.pop()),
        count => Err(format!(
            "expression produced {count} results; collect them with [...]"
        )),
    }
}

fn eval_stream_inputs(expr: &Expr, inputs: &[Val]) -> Result<Vec<Val>, String> {
    if let Expr::Union(branches) = expr {
        let mut results = Vec::with_capacity(branches.len());
        for branch in branches {
            results.extend(eval_stream_inputs(branch, inputs)?);
        }
        return Ok(results);
    }
    let mut results = Vec::with_capacity(inputs.len());
    for input in inputs {
        results.extend(eval_stream(expr, input)?);
    }
    Ok(results)
}

fn eval_stream(expr: &Expr, input: &Val) -> Result<Vec<Val>, String> {
    match expr {
        Expr::Literal(val) => Ok(vec![val.clone()]),
        Expr::StringInterp(parts) => {
            let mut out = String::new();
            for part in parts {
                match part {
                    StringPart::Literal(lit) => out.push_str(lit),
                    StringPart::Expr(inner) => {
                        let values = eval_stream(inner, input)?;
                        if let Some(first) = values.first() {
                            out.push_str(&first.sprint());
                        }
                    }
                }
            }
            Ok(vec![Val::Str(out)])
        }
        Expr::Path(path) => Ok(lookup_path_stream(input, &path.segments)),
        Expr::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.extend(eval_stream(item, input)?);
            }
            Ok(vec![Val::Seq(out)])
        }
        Expr::Map(entries) => {
            let mut out = BTreeMap::new();
            for (key, value) in entries {
                let mut values = eval_stream(value, input)?;
                if let Some(last) = values.pop() {
                    out.insert(key.clone(), last);
                }
            }
            Ok(vec![Val::Map(out)])
        }
        Expr::Pipeline(stages) => {
            let mut values = vec![input.clone()];
            for stage in stages {
                values = eval_stream_inputs(stage, &values)?;
            }
            Ok(values)
        }
        Expr::Union(branches) => {
            let mut results = Vec::with_capacity(branches.len());
            for branch in branches {
                results.extend(eval_stream(branch, input)?);
            }
            Ok(results)
        }
        Expr::ValueUpdate { path, op, value } => {
            let root = input.clone();
            let rhs = if *op == TokenKind::UpdateAssign {
                None
            } else {
                match eval_single(value, &root)? {
                    Some(evaluated) => Some(evaluated),
                    None if *op == TokenKind::Assign => return Ok(vec![root]),
                    None => Some(Val::Null),
                }
            };
            let updater = |old: Val| -> Result<Val, String> {
                match *op {
                    TokenKind::Assign => Ok(rhs.clone().unwrap()),
                    TokenKind::UpdateAssign => Ok(eval_single(value, &old)?.unwrap_or(old)),
                    TokenKind::AddAssign => eval_binary("+", &old, rhs.as_ref().unwrap()),
                    TokenKind::SubAssign => eval_binary("-", &old, rhs.as_ref().unwrap()),
                    TokenKind::MulAssign => eval_binary("*", &old, rhs.as_ref().unwrap()),
                    _ => unreachable!(),
                }
            };
            let updated = update_path(root, &path.segments, &updater)
                .map_err(|err| format!("update {path}: {err}"))?;
            Ok(vec![updated])
        }
        Expr::Binary { op, left, right } => {
            let left_values = eval_stream(left, input)?;
            if op == "//" {
                if left_values.is_empty() {
                    return eval_stream(right, input);
                }
                let mut results = Vec::with_capacity(left_values.len());
                for left_val in left_values {
                    if left_val.is_truthy() {
                        results.push(left_val);
                    } else {
                        results.extend(eval_stream(right, input)?);
                    }
                }
                return Ok(results);
            }
            let needs_right = match op.as_str() {
                "and" => left_values.iter().any(Val::is_truthy),
                "or" => left_values.iter().any(|value| !value.is_truthy()),
                _ => true,
            };
            if !needs_right {
                return Ok(left_values
                    .iter()
                    .map(|left_val| Val::Bool(op == "or" && left_val.is_truthy()))
                    .collect());
            }
            let right_values = eval_stream(right, input)?;
            let mut results = Vec::with_capacity(left_values.len() * right_values.len());
            for left_val in &left_values {
                if op == "and" && !left_val.is_truthy() {
                    results.push(Val::Bool(false));
                    continue;
                }
                if op == "or" && left_val.is_truthy() {
                    results.push(Val::Bool(true));
                    continue;
                }
                for right_val in &right_values {
                    results.push(eval_binary(op, left_val, right_val)?);
                }
            }
            Ok(results)
        }
        Expr::StreamFunc { name, args } => eval_stream_func(name, args, input),
        Expr::Func { name, args } => eval_func(name, args, input),
    }
}

fn lookup_path_stream(value: &Val, path: &[PathSegment]) -> Vec<Val> {
    let Some((first, rest)) = path.split_first() else {
        return vec![value.clone()];
    };
    match first {
        PathSegment::Field(key) => {
            let Val::Map(map) = value else {
                return vec![Val::Null];
            };
            let next = map.get(key).unwrap_or(&Val::Null);
            lookup_path_stream(next, rest)
        }
        PathSegment::Index(idx) => {
            let Val::Seq(items) = value else {
                return vec![Val::Null];
            };
            let mut index = *idx;
            if index < 0 {
                index += items.len() as isize;
            }
            if index < 0 || (index as usize) >= items.len() {
                return vec![Val::Null];
            }
            lookup_path_stream(&items[index as usize], rest)
        }
        PathSegment::Wildcard => {
            let mut results = Vec::new();
            match value {
                Val::Seq(items) => {
                    for item in items {
                        results.extend(lookup_path_stream(item, rest));
                    }
                }
                Val::Map(map) => {
                    for item in map.values() {
                        results.extend(lookup_path_stream(item, rest));
                    }
                }
                _ => {}
            }
            results
        }
    }
}

fn eval_expr_list(exprs: &[Expr], input: &Val) -> Result<Vec<Val>, String> {
    let mut results = Vec::with_capacity(exprs.len());
    for expr in exprs {
        results.extend(eval_stream(expr, input)?);
    }
    Ok(results)
}

fn collection_values(input: &Val) -> Result<Vec<Val>, String> {
    match input {
        Val::Seq(items) => Ok(items.clone()),
        Val::Map(map) => Ok(map.values().cloned().collect()),
        other => Err(format!(
            "expected array or mapping, got {}",
            other.type_name()
        )),
    }
}

fn to_entries(input: &Val) -> Result<Option<Vec<Val>>, String> {
    match input {
        Val::Null => Ok(None),
        Val::Seq(items) => Ok(Some(
            items
                .iter()
                .enumerate()
                .map(|(idx, item)| {
                    let mut entry = BTreeMap::new();
                    entry.insert("key".into(), Val::Int(idx as i64));
                    entry.insert("value".into(), item.clone());
                    Val::Map(entry)
                })
                .collect(),
        )),
        Val::Map(map) => Ok(Some(
            map.iter()
                .map(|(key, item)| {
                    let mut entry = BTreeMap::new();
                    entry.insert("key".into(), Val::Str(key.clone()));
                    entry.insert("value".into(), item.clone());
                    Val::Map(entry)
                })
                .collect(),
        )),
        other => Err(format!("{} has no keys", other.type_name())),
    }
}

fn from_entries(input: &Val) -> Result<BTreeMap<String, Val>, String> {
    let Val::Seq(entries) = input else {
        return Err("from_entries only supports arrays".into());
    };
    let mut result = BTreeMap::new();
    for (idx, item) in entries.iter().enumerate() {
        let Val::Map(entry) = item else {
            return Err(format!("entry {idx} must be a mapping"));
        };
        let Some(key) = entry.get("key") else {
            return Err(format!("entry {idx} has no key"));
        };
        let Some(value) = entry.get("value") else {
            return Err(format!("entry {idx} has no value"));
        };
        let Val::Str(key_str) = key else {
            return Err(format!("entry {idx} key must be a string in override-expr"));
        };
        result.insert(key_str.clone(), value.clone());
    }
    Ok(result)
}

fn eval_stream_func(name: &str, args: &[Expr], input: &Val) -> Result<Vec<Val>, String> {
    match name {
        "map" | "filter" => {
            if args.is_empty() {
                return Err(format!("{name} expects an expression"));
            }
            let values = collection_values(input).map_err(|err| format!("{name}: {err}"))?;
            let mut result = Vec::with_capacity(values.len());
            if name == "map" {
                for expr in args {
                    result.extend(eval_stream_inputs(expr, &values)?);
                }
                return Ok(vec![Val::Seq(result)]);
            }
            for value in values {
                let items = eval_expr_list(args, &value)?;
                if items.iter().any(Val::is_truthy) {
                    result.push(value);
                }
            }
            Ok(vec![Val::Seq(result)])
        }
        "map_values" => {
            if args.is_empty() {
                return Err("map_values expects an expression".into());
            }
            match input {
                Val::Seq(items) => {
                    let mut result = items.clone();
                    for item in &mut result {
                        let mapped = eval_expr_list(args, item)?;
                        if let Some(first) = mapped.into_iter().next() {
                            *item = first;
                        }
                    }
                    Ok(vec![Val::Seq(result)])
                }
                Val::Map(map) => {
                    let mut result = map.clone();
                    for item in result.values_mut() {
                        let mapped = eval_expr_list(args, item)?;
                        if let Some(first) = mapped.into_iter().next() {
                            *item = first;
                        }
                    }
                    Ok(vec![Val::Map(result)])
                }
                other => Err(format!(
                    "map_values only supports arrays and mappings, got {}",
                    other.type_name()
                )),
            }
        }
        "to_entries" => {
            if !args.is_empty() {
                return Err("to_entries expects no arguments".into());
            }
            Ok(to_entries(input)?
                .map(|entries| vec![Val::Seq(entries)])
                .unwrap_or_default())
        }
        "from_entries" => {
            if !args.is_empty() {
                return Err("from_entries expects no arguments".into());
            }
            Ok(vec![Val::Map(from_entries(input)?)])
        }
        "with_entries" => {
            if args.is_empty() {
                return Err("with_entries expects an expression".into());
            }
            if !matches!(input, Val::Map(_)) {
                return Err(format!(
                    "with_entries only supports mappings, got {}",
                    input.type_name()
                ));
            }
            let Some(entries) = to_entries(input)? else {
                return Ok(Vec::new());
            };
            let mut transformed = Vec::with_capacity(entries.len());
            for entry in entries {
                transformed.extend(eval_expr_list(args, &entry)?);
            }
            Ok(vec![Val::Map(from_entries(&Val::Seq(transformed))?)])
        }
        "any_c" | "all_c" => {
            if args.is_empty() {
                return Err(format!("{name} expects a condition"));
            }
            let Val::Seq(values) = input else {
                return Err(format!(
                    "{name} only supports arrays, got {}",
                    input.type_name()
                ));
            };
            let default = name == "all_c";
            for value in values {
                let items = eval_expr_list(args, value)?;
                let Some(first) = items.first() else {
                    continue;
                };
                let matched = first.is_truthy();
                if name == "any_c" && matched {
                    return Ok(vec![Val::Bool(true)]);
                }
                if name == "all_c" && !matched {
                    return Ok(vec![Val::Bool(false)]);
                }
            }
            Ok(vec![Val::Bool(default)])
        }
        _ => Err(format!("unsupported stream function {name:?}")),
    }
}

fn split_text(value: &str, sep: &str) -> Val {
    // 空分隔符按 Unicode 码点拆分，不在首尾额外生成空串。
    Val::Seq(if sep.is_empty() {
        value.chars().map(|ch| Val::Str(ch.to_string())).collect()
    } else {
        value.split(sep).map(|s| Val::Str(s.to_owned())).collect()
    })
}

fn upper_simple(value: &str) -> String {
    // Go strings.ToUpper 采用单码点映射。带下标 iota 的希腊字母有独立的
    // 单码点大写形式，其他会展开为多个码点的字符（如 ß）保持原样。
    value
        .chars()
        .map(|ch| match ch {
            'ᾀ'..='ᾇ' | 'ᾐ'..='ᾗ' | 'ᾠ'..='ᾧ' => char::from_u32(ch as u32 + 8).unwrap(),
            'ᾳ' => 'ᾼ',
            'ῃ' => 'ῌ',
            'ῳ' => 'ῼ',
            _ => {
                let mut upper = ch.to_uppercase();
                match (upper.next(), upper.next()) {
                    (Some(single), None) => single,
                    _ => ch,
                }
            }
        })
        .collect()
}

fn eval_func(name: &str, raw_args: &[Expr], input: &Val) -> Result<Vec<Val>, String> {
    let mut args = Vec::with_capacity(raw_args.len());
    for arg in raw_args {
        args.push(eval_single(arg, input)?);
    }
    let check_count = |want: &[usize]| -> Result<(), String> {
        if want.contains(&args.len()) {
            Ok(())
        } else {
            Err(format!(
                "{name} expects {want:?} arguments, got {}",
                args.len()
            ))
        }
    };
    let string_arg = |index: usize| -> Result<&str, String> {
        match args.get(index).and_then(Option::as_ref) {
            Some(Val::Str(text)) => Ok(text.as_str()),
            _ => Err(format!("{name} argument {} must be a string", index + 1)),
        }
    };

    match name {
        "select" => {
            check_count(&[1])?;
            match &args[0] {
                Some(cond) if cond.is_truthy() => Ok(vec![input.clone()]),
                _ => Ok(Vec::new()),
            }
        }
        "not" => {
            check_count(&[0])?;
            Ok(vec![Val::Bool(!input.is_truthy())])
        }
        "reverse" => {
            check_count(&[0])?;
            let Val::Seq(values) = input else {
                return Err(format!(
                    "reverse only supports arrays, got {}",
                    input.type_name()
                ));
            };
            let mut result = values.clone();
            result.reverse();
            Ok(vec![Val::Seq(result)])
        }
        "sort" => {
            check_count(&[0])?;
            let Val::Seq(values) = input else {
                return Err(format!(
                    "sort only supports arrays in override-expr, got {}",
                    input.type_name()
                ));
            };
            for value in values {
                if !value.is_scalar() {
                    return Err("sort only supports scalar array values in override-expr".into());
                }
            }
            let mut result = values.clone();
            let mut sort_err = None;
            result.sort_by(|left, right| match compare_sort_values(left, right) {
                Ok(order) => order,
                Err(err) => {
                    if sort_err.is_none() {
                        sort_err = Some(err);
                    }
                    Ordering::Equal
                }
            });
            if let Some(err) = sort_err {
                return Err(err);
            }
            Ok(vec![Val::Seq(result)])
        }
        "unique" => {
            check_count(&[0])?;
            let Val::Seq(values) = input else {
                return Err(format!(
                    "unique only supports arrays, got {}",
                    input.type_name()
                ));
            };
            let mut result = Vec::with_capacity(values.len());
            let mut seen = HashSet::with_capacity(values.len());
            for value in values {
                let key = unique_key(value);
                if seen.insert(key) {
                    result.push(value.clone());
                }
            }
            Ok(vec![Val::Seq(result)])
        }
        "flatten" => {
            check_count(&[0, 1])?;
            let Val::Seq(values) = input else {
                return Err(format!(
                    "flatten only supports arrays, got {}",
                    input.type_name()
                ));
            };
            let depth = if let Some(arg) = args.first() {
                match arg.as_ref().and_then(Val::number) {
                    Some((num, true)) if num >= 0.0 => Some(num as usize),
                    _ => return Err("flatten depth must be a non-negative integer".into()),
                }
            } else {
                None
            };
            Ok(vec![Val::Seq(flatten_array(values, depth))])
        }
        "any" | "all" => {
            check_count(&[0])?;
            let Val::Seq(values) = input else {
                return Err(format!(
                    "{name} only supports arrays, got {}",
                    input.type_name()
                ));
            };
            let result = if name == "any" {
                values.iter().any(Val::is_truthy)
            } else {
                values.iter().all(Val::is_truthy)
            };
            Ok(vec![Val::Bool(result)])
        }
        "length" => {
            check_count(&[0])?;
            let len = match input {
                Val::Null => 0,
                Val::Str(text) => text.len(),
                Val::Seq(items) => items.len(),
                Val::Map(entries) => entries.len(),
                Val::Bool(_) | Val::Int(_) | Val::Float(_) => input.sprint().len(),
            };
            Ok(vec![Val::Int(len as i64)])
        }
        "type" => {
            check_count(&[0])?;
            Ok(vec![Val::Str(input.type_name().into())])
        }
        "keys" => {
            check_count(&[0])?;
            match input {
                Val::Map(map) => Ok(vec![Val::Seq(map.keys().cloned().map(Val::Str).collect())]),
                Val::Seq(items) => Ok(vec![Val::Seq(
                    (0..items.len()).map(|idx| Val::Int(idx as i64)).collect(),
                )]),
                other => Err(format!("keys cannot be used with {}", other.type_name())),
            }
        }
        "has" => {
            check_count(&[1])?;
            match input {
                Val::Map(map) => {
                    let key = string_arg(0)?;
                    Ok(vec![Val::Bool(map.contains_key(key))])
                }
                Val::Seq(items) => {
                    let Some((num, true)) = args[0].as_ref().and_then(Val::number) else {
                        return Ok(vec![Val::Bool(false)]);
                    };
                    let mut index = num as isize;
                    if index < 0 {
                        index += items.len() as isize;
                    }
                    Ok(vec![Val::Bool(
                        index >= 0 && (index as usize) < items.len(),
                    )])
                }
                _ => Ok(vec![Val::Bool(false)]),
            }
        }
        "contains" => {
            check_count(&[1])?;
            let arg = args[0].as_ref().unwrap_or(&Val::Null);
            match input {
                Val::Str(text) => {
                    let needle = string_arg(0)?;
                    Ok(vec![Val::Bool(text.contains(needle))])
                }
                Val::Seq(_) => {
                    if !matches!(arg, Val::Seq(_)) {
                        return Err(format!(
                            "{} cannot check contained in !!seq",
                            arg.type_name()
                        ));
                    }
                    Ok(vec![Val::Bool(val_contains(input, arg))])
                }
                Val::Map(_) => {
                    if !matches!(arg, Val::Map(_)) {
                        return Err(format!(
                            "{} cannot check contained in !!map",
                            arg.type_name()
                        ));
                    }
                    Ok(vec![Val::Bool(val_contains(input, arg))])
                }
                _ => {
                    if !arg.is_scalar() {
                        return Err(format!(
                            "{} cannot check contained in {}",
                            arg.type_name(),
                            input.type_name()
                        ));
                    }
                    if input.type_name() != arg.type_name() {
                        return Ok(vec![Val::Bool(false)]);
                    }
                    Ok(vec![Val::Bool(val_equal(input, arg))])
                }
            }
        }
        "sub" | "test" => {
            if name == "test" {
                check_count(&[1, 2])?;
                if args.len() == 2 {
                    let options = string_arg(1)?;
                    if !options.chars().all(|ch| ch == 'g') {
                        return Err(format!("unsupported test options {options:?}"));
                    }
                }
            } else {
                check_count(&[2])?;
            }
            let Val::Str(value) = input else {
                return Err(format!("{name} requires string input"));
            };
            let pattern = string_arg(0)?;
            let re =
                Regex::new(pattern).map_err(|err| format!("invalid regular expression: {err}"))?;
            if name == "test" {
                return Ok(vec![Val::Bool(re.is_match(value))]);
            }
            let replacement = string_arg(1)?;
            Ok(vec![Val::Str(re.replace_all(value, replacement))])
        }
        "split" => {
            check_count(&[1])?;
            if matches!(input, Val::Null) {
                return Ok(Vec::new());
            }
            let Val::Str(value) = input else {
                return Err("split requires string input".into());
            };
            let sep = string_arg(0)?;
            Ok(vec![split_text(value, sep)])
        }
        "join" => {
            check_count(&[1])?;
            let Val::Seq(values) = input else {
                return Err("join requires array input".into());
            };
            let sep = string_arg(0)?;
            let parts = values
                .iter()
                .map(|value| match value {
                    Val::Null | Val::Seq(_) | Val::Map(_) => String::new(),
                    Val::Str(text) => text.clone(),
                    other => other.sprint(),
                })
                .collect::<Vec<_>>();
            Ok(vec![Val::Str(parts.join(sep))])
        }
        "upcase" | "downcase" | "trim" => {
            check_count(&[0])?;
            let Val::Str(value) = input else {
                return Err(format!("{name} requires string input"));
            };
            let out = match name {
                "upcase" => upper_simple(value),
                "downcase" => lower_simple(value),
                _ => value.trim().to_owned(),
            };
            Ok(vec![Val::Str(out)])
        }
        "tostring" => {
            check_count(&[0])?;
            if let Val::Str(text) = input {
                return Ok(vec![Val::Str(text.clone())]);
            }
            Ok(vec![Val::Str(encode_yaml(input))])
        }
        "tonumber" => {
            check_count(&[0])?;
            if input.number().is_some() {
                return Ok(vec![input.clone()]);
            }
            let Val::Str(value) = input else {
                return Err("tonumber requires string or number input".into());
            };
            number::parse(value)
                .map(|n| vec![n])
                .ok_or_else(|| format!("cannot convert {value:?} to number"))
        }
        _ => Err(format!("unsupported function {name:?}")),
    }
}

fn eval_binary(op: &str, left: &Val, right: &Val) -> Result<Val, String> {
    match op {
        "and" => Ok(Val::Bool(left.is_truthy() && right.is_truthy())),
        "or" => Ok(Val::Bool(left.is_truthy() || right.is_truthy())),
        "//" => Ok(if left.is_truthy() {
            left.clone()
        } else {
            right.clone()
        }),
        "==" => Ok(Val::Bool(yq_equal(left, right))),
        "!=" => Ok(Val::Bool(!yq_equal(left, right))),
        "<" | "<=" | ">" | ">=" => {
            if !left.is_scalar() || !right.is_scalar() {
                return Err(format!(
                    "cannot compare {} and {}",
                    left.type_name(),
                    right.type_name()
                ));
            }
            if matches!(left, Val::Null) || matches!(right, Val::Null) {
                let both_null = matches!((left, right), (Val::Null, Val::Null));
                return Ok(Val::Bool(both_null && matches!(op, "<=" | ">=")));
            }
            let cmp = compare_values(left, right)?;
            Ok(Val::Bool(match op {
                "<" => cmp == Ordering::Less,
                "<=" => cmp != Ordering::Greater,
                ">" => cmp == Ordering::Greater,
                _ => cmp != Ordering::Less,
            }))
        }
        "+" => {
            if matches!(left, Val::Null) {
                return Ok(right.clone());
            }
            if let Val::Str(left_str) = left {
                if matches!(right, Val::Null) {
                    return Ok(Val::Str(left_str.clone()));
                }
                if !right.is_scalar() {
                    return Err(format!("cannot add string and {}", right.type_name()));
                }
                return Ok(Val::Str(format!("{left_str}{}", right.sprint())));
            }
            if let Val::Seq(left_seq) = left {
                let mut out = left_seq.clone();
                if matches!(right, Val::Null) {
                    return Ok(Val::Seq(out));
                }
                if let Val::Seq(right_seq) = right {
                    out.extend(right_seq.iter().cloned());
                } else {
                    out.push(right.clone());
                }
                return Ok(Val::Seq(out));
            }
            if let Val::Map(left_map) = left {
                let Val::Map(right_map) = right else {
                    return Err(format!("cannot add mapping and {}", right.type_name()));
                };
                let mut out = left_map.clone();
                for (key, value) in right_map {
                    out.insert(key.clone(), value.clone());
                }
                return Ok(Val::Map(out));
            }
            if let Val::Str(right_str) = right
                && left.is_scalar()
            {
                return Ok(Val::Str(format!("{}{right_str}", left.sprint())));
            }
            eval_numbers("+", left, right)
        }
        "-" => {
            if matches!(left, Val::Null) {
                return Ok(right.clone());
            }
            if let Val::Seq(left_seq) = left {
                let Val::Seq(right_seq) = right else {
                    return Err(format!(
                        "{} cannot be subtracted from !!seq",
                        right.type_name()
                    ));
                };
                let out = left_seq
                    .iter()
                    .filter(|item| !right_seq.iter().any(|cand| val_equal(item, cand)))
                    .cloned()
                    .collect();
                return Ok(Val::Seq(out));
            }
            eval_numbers("-", left, right)
        }
        "*" => {
            if matches!(right, Val::Null) {
                return Ok(left.clone());
            }
            if matches!(left, Val::Null) && matches!(right, Val::Seq(_) | Val::Map(_)) {
                return Ok(right.clone());
            }
            if let Val::Map(left_map) = left {
                let Val::Map(right_map) = right else {
                    return Err(format!("cannot multiply mapping and {}", right.type_name()));
                };
                return Ok(Val::Map(merge_maps(left_map, right_map)));
            }
            if matches!(left, Val::Seq(_)) && matches!(right, Val::Seq(_)) {
                return Ok(right.clone());
            }
            if let Val::Str(text) = left {
                return repeat_string(text, right);
            }
            if let Val::Str(text) = right {
                return repeat_string(text, left);
            }
            eval_numbers("*", left, right)
        }
        "/" => {
            if let Val::Str(left_str) = left {
                let Val::Str(right_str) = right else {
                    return Err(format!(
                        "operator / cannot be used with !!str and {}",
                        right.type_name()
                    ));
                };
                if left_str.is_empty() {
                    return Ok(Val::Seq(Vec::new()));
                }
                return Ok(split_text(left_str, right_str));
            }
            eval_numbers("/", left, right)
        }
        "%" => eval_numbers("%", left, right),
        _ => Err(format!("unsupported operator {op:?}")),
    }
}

fn repeat_string(text: &str, count_val: &Val) -> Result<Val, String> {
    let Some((count, true)) = count_val.number() else {
        return Err("string multiplier must be a non-negative integer".into());
    };
    if count < 0.0 {
        return Err("string multiplier must be a non-negative integer".into());
    }
    if count > 10_000_000.0 {
        return Err("string multiplier cannot exceed 10 million".into());
    }
    Ok(Val::Str(text.repeat(count as usize)))
}

fn eval_numbers(op: &str, left: &Val, right: &Val) -> Result<Val, String> {
    let (Some((left_num, left_int)), Some((right_num, right_int))) =
        (left.number(), right.number())
    else {
        return Err(format!(
            "operator {op} cannot be used with {} and {}",
            left.type_name(),
            right.type_name()
        ));
    };
    let both_int = left_int && right_int;
    match op {
        "+" => Ok(if both_int {
            Val::Int((left_num as i64).wrapping_add(right_num as i64))
        } else {
            Val::Float(left_num + right_num)
        }),
        "-" => Ok(if both_int {
            Val::Int((left_num as i64).wrapping_sub(right_num as i64))
        } else {
            Val::Float(left_num - right_num)
        }),
        "*" => Ok(if both_int {
            Val::Int((left_num as i64).wrapping_mul(right_num as i64))
        } else {
            Val::Float(left_num * right_num)
        }),
        "/" => Ok(Val::Float(left_num / right_num)),
        "%" => {
            if both_int {
                let r = right_num as i64;
                if r == 0 {
                    return Err("cannot modulo by zero".into());
                }
                Ok(Val::Int((left_num as i64).wrapping_rem(r)))
            } else {
                Ok(Val::Float(left_num % right_num))
            }
        }
        _ => Err(format!("unsupported numeric operator {op:?}")),
    }
}

fn compare_values(left: &Val, right: &Val) -> Result<Ordering, String> {
    if let Some((left_num, _)) = left.number() {
        let Some((right_num, _)) = right.number() else {
            return Err(format!("cannot compare number and {}", right.type_name()));
        };
        return Ok(if left_num < right_num {
            Ordering::Less
        } else if left_num > right_num {
            Ordering::Greater
        } else {
            Ordering::Equal
        });
    }
    if let (Val::Str(left_str), Val::Str(right_str)) = (left, right) {
        return Ok(left_str.cmp(right_str));
    }
    Err(format!(
        "cannot compare {} and {}",
        left.type_name(),
        right.type_name()
    ))
}

fn compare_sort_values(left: &Val, right: &Val) -> Result<Ordering, String> {
    let rank = |value: &Val| match value {
        Val::Null => 0,
        Val::Bool(_) => 1,
        Val::Int(_) | Val::Float(_) => 2,
        Val::Str(_) => 3,
        Val::Seq(_) | Val::Map(_) => 4,
    };
    let (left_rank, right_rank) = (rank(left), rank(right));
    if left_rank != right_rank {
        return Ok(left_rank.cmp(&right_rank));
    }
    match left_rank {
        0 => Ok(Ordering::Equal),
        1 => {
            let (Val::Bool(a), Val::Bool(b)) = (left, right) else {
                unreachable!()
            };
            Ok(a.cmp(b))
        }
        2 | 3 => compare_values(left, right),
        _ => Err("sort only supports scalar array values in override-expr".into()),
    }
}

fn flatten_array(values: &[Val], depth: Option<usize>) -> Vec<Val> {
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        match (value, depth) {
            (Val::Seq(children), None) => out.extend(flatten_array(children, None)),
            (Val::Seq(children), Some(d)) if d > 0 => {
                out.extend(flatten_array(children, Some(d - 1)));
            }
            _ => out.push(value.clone()),
        }
    }
    out
}

fn unique_key(value: &Val) -> String {
    if value.is_scalar() {
        value.sprint()
    } else {
        encode_yaml(value)
    }
}

fn val_equal(left: &Val, right: &Val) -> bool {
    match (left, right) {
        (Val::Null, Val::Null) => true,
        (Val::Bool(a), Val::Bool(b)) => a == b,
        (Val::Int(a), Val::Int(b)) => a == b,
        (Val::Float(a), Val::Float(b)) => a == b,
        (Val::Str(a), Val::Str(b)) => a == b,
        (Val::Seq(a), Val::Seq(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| val_equal(x, y))
        }
        (Val::Map(a), Val::Map(b)) => {
            a.len() == b.len()
                && a.iter()
                    .zip(b)
                    .all(|((k1, v1), (k2, v2))| k1 == k2 && val_equal(v1, v2))
        }
        _ => false,
    }
}

fn yq_equal(left: &Val, right: &Val) -> bool {
    if !left.is_scalar() || !right.is_scalar() {
        return false;
    }
    if matches!(left, Val::Null) || matches!(right, Val::Null) {
        return matches!((left, right), (Val::Null, Val::Null));
    }
    if let (Some((l_num, l_int)), Some((r_num, r_int))) = (left.number(), right.number()) {
        return l_int == r_int && l_num == r_num;
    }
    left.sprint() == right.sprint()
}

fn val_contains(container: &Val, contained: &Val) -> bool {
    match container {
        Val::Str(text) => matches!(contained, Val::Str(needle) if text.contains(needle.as_str())),
        Val::Seq(items) => {
            let slice;
            let wanted: &[Val] = match contained {
                Val::Seq(vals) => vals.as_slice(),
                other => {
                    slice = [other.clone()];
                    &slice
                }
            };
            wanted.iter().all(|needle| {
                items
                    .iter()
                    .any(|cand| val_equal(cand, needle) || val_contains(cand, needle))
            })
        }
        Val::Map(map) => {
            let Val::Map(wanted) = contained else {
                return false;
            };
            wanted.iter().all(|(key, needle)| {
                map.get(key)
                    .is_some_and(|cand| val_equal(cand, needle) || val_contains(cand, needle))
            })
        }
        _ => false,
    }
}

fn merge_maps(
    left: &BTreeMap<String, Val>,
    right: &BTreeMap<String, Val>,
) -> BTreeMap<String, Val> {
    let mut out = left.clone();
    for (key, right_val) in right {
        if let (Some(Val::Map(left_sub)), Val::Map(right_sub)) = (out.get(key), right_val) {
            let merged = merge_maps(left_sub, right_sub);
            out.insert(key.clone(), Val::Map(merged));
        } else {
            out.insert(key.clone(), right_val.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn run_exprs(mut value: Value, exprs: &[&str]) -> BTreeMap<String, Val> {
        let mut map = map_from_json(value.as_object_mut().unwrap());
        for source in exprs {
            let expr = OverrideExpr::parse(source).unwrap();
            expr.apply_map(&mut map).unwrap();
        }
        map
    }

    #[test]
    fn unicode_text_and_yaml_number_names() {
        let result = run_exprs(
            json!({"name":"ß-İ-ΟΣ-ᾀ"}),
            &[
                r#".upper = (.name | upcase)"#,
                r#".lower = (.name | downcase)"#,
                r#".glyphs = ("港é" | split("") | join(":"))"#,
                r#".divided = (("東京" / "") | join("-"))"#,
                r#".empty = ("" | split("") | length)"#,
                r#".zero = ("-0.0" | tonumber | tostring)"#,
                r#".yaml = ("+Inf" | tonumber | tostring)"#,
                r#".plain = ("+" + ("+Inf" | tonumber))"#,
            ],
        );
        for (key, text) in [
            ("upper", "ß-İ-ΟΣ-ᾈ"),
            ("lower", "ß-i-οσ-ᾀ"),
            ("glyphs", "港:e:́"),
            ("divided", "東-京"),
            ("empty", "0"),
            ("zero", "-0"),
            ("yaml", ".inf"),
            ("plain", "++Inf"),
        ] {
            assert_eq!(result[key].sprint(), text, "{key}");
        }
    }

    #[test]
    fn assignments_and_collections_match_reference() {
        let result = run_exprs(
            json!({
                "name": "HK-01",
                "existing": "keep",
                "score": 3,
                "ports": [80, 443, 8080],
                "tags": ["base"],
                "weights": {"a": 1, "b": 2},
                "labels": ["edge", "premium"],
                "options": {"tls": {"sni": "example.com"}},
                "servers": [
                    {"host": "a", "secret": "x", "enabled": true},
                    {"host": "b", "secret": "y", "enabled": false}
                ],
                "password": "secret",
                "obsolete": true
            }),
            &[
                ".udp = true",
                ".skip-cert-verify = false",
                r#".plugin-opts.mode = "tls""#,
                ".ports[1] = 8443",
                ".slots[2].enabled = true",
                ".weights[] += 1",
                r#"."quoted.field" = "quoted""#,
                r#".tags += ["edge"]"#,
                r#".missing = .missing // "fallback""#,
                r#".existing = .existing // "ignored""#,
                r#".name |= sub("^HK-(.*)$"; "Hong Kong $1")"#,
                r#".name = "[Provider] " + .name"#,
                ".score *= 2",
                ".labels[] |= upcase",
                r#".enabled = (.score >= 6 and has("name"))"#,
                r#"(select(.score > 5) | .tier) = "fast" | (select(.score <= 5) | .tier) = "slow""#,
                r#".options *= {"tls": {"enabled": true}, "retries": 3}"#,
                ".ports -= [80, 8080]",
                "del(.password, .obsolete)",
                "del(.servers[].secret)",
                r#"(.servers[] | select(.enabled) | .host) |= upcase"#,
            ],
        );
        assert!(val_equal(&result["udp"], &Val::Bool(true)));
        assert!(val_equal(&result["skip-cert-verify"], &Val::Bool(false)));
        assert!(val_equal(
            &result["name"],
            &Val::Str("[Provider] Hong Kong 01".into())
        ));
        assert!(val_equal(&result["score"], &Val::Int(6)));
        assert!(val_equal(&result["tier"], &Val::Str("fast".into())));
        assert!(val_equal(&result["missing"], &Val::Str("fallback".into())));
        assert!(val_equal(&result["existing"], &Val::Str("keep".into())));
        assert!(!result.contains_key("password"));
        assert!(!result.contains_key("obsolete"));
        assert!(val_equal(&result["ports"], &Val::Seq(vec![Val::Int(8443)])));
        assert!(val_equal(
            &result["labels"],
            &Val::Seq(vec![Val::Str("EDGE".into()), Val::Str("PREMIUM".into())])
        ));
        assert!(val_equal(
            &result["quoted.field"],
            &Val::Str("quoted".into())
        ));
        let Val::Seq(servers) = &result["servers"] else {
            panic!()
        };
        let Val::Map(first) = &servers[0] else {
            panic!()
        };
        assert!(val_equal(&first["host"], &Val::Str("A".into())));
        assert!(!first.contains_key("secret"));
    }

    #[test]
    fn yq_semantics_interpolation_and_streams_match_reference() {
        let result = run_exprs(
            json!({
                "name": "node",
                "type": "ss",
                "port": 443,
                "options": {"b": 2, "a": 1},
                "mixed": [3, null, false, 2, true],
                "duplicates": [1, 1, "1", "1"],
                "nested": [1, [2, [3]]],
                "items": [
                    {"name": "first", "port": 80, "enabled": true},
                    {"name": "second", "port": 443, "enabled": false}
                ],
                "scores": {"a": 1, "b": 2},
                "one": 1,
                "zero": 0,
                "float": 1.5
            }),
            &[
                r#".label = "[\(.type)] \(.name):\(.port)""#,
                r#".fallback-label = "\(.missing // \"default\")-\(.name)""#,
                r#".first-label = "\((.name, .type))""#,
                r#".options-text = "\(.options)""#,
                ".hex = 0x10",
                ".reversed = (.mixed | reverse)",
                ".sorted = (.mixed | sort)",
                ".deduplicated = (.duplicates | unique)",
                ".flattened = (.nested | flatten)",
                ".flattened-once = (.nested | flatten(1))",
                ".name-ports = [.items[] | (.name, .port)]",
                ".filtered = (.items | filter(.enabled))",
                ".mapped-scores = (.scores | map_values(. + 1))",
                ".selected-scores = (.scores | map_values(select(. > 1)))",
                ".upper-options = (.options | with_entries(.key |= upcase))",
                ".has-large = ([.items[].port] | any_c(. > 100))",
                ".all-pos = ([.items[].port] | all_c(. > 0))",
                r#".eq-int-float = (1 == 1.0)"#,
                r#".eq-int-str = (1 == "1")"#,
                r#".eq-seq = ([1, 2] == [1, 2])"#,
                r#".raw-esc = "a\tb\u754c""#,
                r#".stream-map = {"omitted": select(false), "last": (.items[].port)}"#,
                ".inf = .one / .zero",
                ".nan = .zero / .zero",
                ".fmod = .float % .zero",
            ],
        );
        assert!(val_equal(
            &result["label"],
            &Val::Str("[ss] node:443".into())
        ));
        assert!(val_equal(
            &result["fallback-label"],
            &Val::Str("default-node".into())
        ));
        assert!(val_equal(&result["first-label"], &Val::Str("node".into())));
        assert!(val_equal(
            &result["options-text"],
            &Val::Str("a: 1\nb: 2".into())
        ));
        assert!(val_equal(&result["hex"], &Val::Int(16)));
        assert!(val_equal(
            &result["deduplicated"],
            &Val::Seq(vec![Val::Int(1)])
        ));
        assert!(val_equal(
            &result["name-ports"],
            &Val::Seq(vec![
                Val::Str("first".into()),
                Val::Str("second".into()),
                Val::Int(80),
                Val::Int(443),
            ])
        ));
        assert!(val_equal(&result["eq-int-float"], &Val::Bool(false)));
        assert!(val_equal(&result["eq-int-str"], &Val::Bool(true)));
        assert!(val_equal(&result["eq-seq"], &Val::Bool(false)));
        assert!(val_equal(
            &result["raw-esc"],
            &Val::Str(r"a\tb\u754c".into())
        ));
        let Val::Map(sm) = &result["stream-map"] else {
            panic!()
        };
        assert!(!sm.contains_key("omitted"));
        assert!(val_equal(&sm["last"], &Val::Int(443)));
        assert!(matches!(result["inf"], Val::Float(v) if v.is_infinite() && v.is_sign_positive()));
        assert!(matches!(result["nan"], Val::Float(v) if v.is_nan()));
        assert!(matches!(result["fmod"], Val::Float(v) if v.is_nan()));
    }

    #[test]
    fn delete_uses_original_indexes_and_errors_match() {
        let result = run_exprs(
            json!({"values": [0, 1, 2, 3]}),
            &["del(.values[0], .values[2])"],
        );
        assert!(val_equal(
            &result["values"],
            &Val::Seq(vec![Val::Int(1), Val::Int(3)])
        ));

        let err = OverrideExpr::parse(".udp =").unwrap_err();
        assert!(err.contains("expected value"));

        let mut map = map_from_json(json!({"items": [1, 2]}).as_object().unwrap());
        let expr = OverrideExpr::parse(".result = (.items[])").unwrap();
        let err = expr.apply_map(&mut map).unwrap_err();
        assert!(err.contains("expression produced 2 results"));

        let expr = OverrideExpr::parse(r#".value = "x" * 10000001"#).unwrap();
        let err = expr.apply_map(&mut map).unwrap_err();
        assert!(err.contains("cannot exceed 10 million"));
    }

    #[test]
    fn top_level_filter_pipeline_replaces_root_mapping() {
        let result = run_exprs(
            json!({"name": "node", "udp": false}),
            &[
                ". | with_entries(.key |= upcase)",
                r#"{"name": .NAME, "udp": .UDP, "type": "ss"}"#,
            ],
        );
        assert!(val_equal(&result["name"], &Val::Str("node".into())));
        assert!(val_equal(&result["udp"], &Val::Bool(false)));
        assert!(val_equal(&result["type"], &Val::Str("ss".into())));
        assert_eq!(result.len(), 3);
    }
}
