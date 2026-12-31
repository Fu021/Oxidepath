//! A YAML reader with go-yaml v3's decoding rules, which mihomo uses for configuration and
//! provider files.
//!
//! Scalars resolve like go-yaml's `resolve`: only `true`/`True`/`TRUE` and the `false` forms are
//! booleans in untyped positions, integers parse with Go's base prefixes including leading-zero
//! octal, and dates resolve to timestamps. Typed positions then follow go-yaml's `scalar`: string
//! fields take the source text, integer fields truncate floats, boolean fields also take the YAML
//! 1.1 words such as `yes` and `off`, and quoted numbers are not integers. A null struct field
//! keeps its default, a mapping repeating a key is an error, merge keys never override explicit
//! keys, and only the first document is read.

pub(crate) mod emit;

use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet},
    fmt,
    rc::Rc,
};

use granit_parser::{Event, Parser, ScalarStyle};
use serde::de::{
    self, DeserializeOwned, DeserializeSeed, EnumAccess, IntoDeserializer, MapAccess, SeqAccess,
    VariantAccess, Visitor,
};

/// Nesting deeper than this is rejected so that decoding cannot exhaust the stack.
const MAX_DEPTH: usize = 512;
const TIMESTAMP_KEY: &str = "!!timestamp";
/// Marks the error a null struct field or sequence element raises when its target keeps its
/// value in go-yaml, followed by the node's address.
const UNCHANGED: &str = "\u{1}yaml-unchanged:";

#[derive(Debug)]
pub(crate) struct Error(String);

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl de::Error for Error {
    fn custom<T: fmt::Display>(message: T) -> Self {
        Self(message.to_string())
    }
}

/// Decodes the first document of `input`. An input without a document decodes like a null
/// document, leaving every field at its default.
///
/// go-yaml sets a null pointer, slice, map or interface to nil but leaves other null targets
/// unchanged, and drops null elements of such types from a slice. Serde does not reveal the target
/// type before decoding, so a null that reaches a scalar or struct target fails with a marker and
/// the document is decoded again with that node skipped.
pub(crate) fn from_str<T: DeserializeOwned>(input: &str) -> Result<T, Error> {
    let root = parse(input)?.unwrap_or_else(|| Rc::new(Node::null()));
    let context = Context::default();
    loop {
        context.reset();
        let error = match T::deserialize(Value::new(&root, &context)) {
            Ok(value) => return Ok(value),
            Err(error) => error,
        };
        let skipped = error
            .0
            .split_once(UNCHANGED)
            .and_then(|(_, rest)| rest.split('\u{1}').next())
            .and_then(|address| address.parse().ok());
        match skipped {
            Some(address) if context.skipped.borrow_mut().insert(address) => {}
            _ => return Err(error),
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Style {
    Plain,
    Quoted,
    Block,
}

enum Node {
    Scalar {
        value: String,
        /// The explicit tag in go-yaml's short form, empty when absent or `!`.
        tag: String,
        style: Style,
        line: usize,
    },
    Sequence {
        items: Vec<Rc<Node>>,
        line: usize,
    },
    Mapping {
        entries: Vec<(Rc<Node>, Rc<Node>)>,
        line: usize,
    },
    Alias {
        target: Rc<Node>,
        anchor: usize,
        line: usize,
    },
    /// An alias to an anchor whose node encloses the alias.
    Recursive {
        anchor: usize,
    },
}

impl Node {
    fn null() -> Self {
        Self::Scalar {
            value: String::new(),
            tag: String::new(),
            style: Style::Plain,
            line: 1,
        }
    }

    fn line(&self) -> usize {
        match self {
            Self::Scalar { line, .. }
            | Self::Sequence { line, .. }
            | Self::Mapping { line, .. }
            | Self::Alias { line, .. } => *line,
            Self::Recursive { .. } => 0,
        }
    }

    /// Follows aliases to the node they name.
    fn target(&self) -> &Node {
        let mut node = self;
        while let Self::Alias { target, .. } = node {
            node = target;
        }
        node
    }

    fn indicated_string(&self) -> bool {
        matches!(self, Self::Scalar { tag, style, .. }
            if tag == "!!str" || tag.is_empty() && *style != Style::Plain)
    }

    fn resolved(&self) -> Result<(String, Resolved), Error> {
        let Self::Scalar { value, tag, .. } = self else {
            return Ok((String::new(), Resolved::Str));
        };
        if self.indicated_string() {
            return Ok(("!!str".into(), Resolved::Str));
        }
        let (rtag, resolved) = resolve(tag, value).map_err(Error)?;
        if rtag == "!!binary" {
            let data = crate::go_base64::STD
                .decode(value)
                .map_err(|_| Error("!!binary value contains invalid base64 data".into()))?;
            return Ok((
                rtag,
                Resolved::Binary(String::from_utf8_lossy(&data).into_owned()),
            ));
        }
        Ok((rtag, resolved))
    }

    fn is_null(&self) -> bool {
        matches!(self.target().resolved(), Ok((_, Resolved::Null)))
    }

    /// go-yaml's `isMerge`: an untagged or `!!merge` plain `<<` key.
    fn is_merge(&self) -> bool {
        matches!(self, Self::Scalar { value, tag, style: Style::Plain, .. }
            if value == "<<" && (tag.is_empty() || tag == "!!merge"))
    }

    /// The kind and text go-yaml compares when it rejects a repeated mapping key.
    fn identity(&self) -> (u8, String) {
        match self {
            Self::Scalar { value, .. } => (0, value.clone()),
            Self::Sequence { .. } => (1, String::new()),
            Self::Mapping { .. } => (2, String::new()),
            Self::Alias { anchor, .. } | Self::Recursive { anchor } => (3, anchor.to_string()),
        }
    }

    fn describe(&self) -> String {
        match self.target() {
            node @ Self::Scalar { value, .. } => {
                let tag = node.resolved().map(|(tag, _)| tag).unwrap_or_default();
                format!("{tag} `{value}`")
            }
            Self::Sequence { .. } => "!!seq".into(),
            Self::Mapping { .. } => "!!map".into(),
            Self::Alias { .. } | Self::Recursive { .. } => "alias".into(),
        }
    }
}

pub(crate) enum Resolved {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    Str,
    Timestamp,
    Binary(String),
}

/// libyaml 的错误文案与行号。未闭合的流式集合在流末尾报错：Go 取集合起点的 0 起行号，
/// 为 0 时取流末尾所在行（libyaml 在末尾补一个换行）。
fn scan_error(input: &str, error: &granit_parser::ScanError) -> Error {
    let line = error.marker().line();
    let flow = match error.kind() {
        granit_parser::ErrorKind::UnclosedFlowCollection { open: '[' } => {
            Some("did not find expected ',' or ']'")
        }
        granit_parser::ErrorKind::UnclosedFlowCollection { open: '{' } => {
            Some("did not find expected ',' or '}'")
        }
        _ => None,
    };
    let Some(problem) = flow else {
        return Error(format!("yaml: line {line}: {}", error.info()));
    };
    let line = if line > 1 {
        line - 1
    } else {
        input.lines().count()
    };
    if line == 0 {
        Error(format!("yaml: {problem}"))
    } else {
        Error(format!("yaml: line {line}: {problem}"))
    }
}

/// Go 的 YAML 输出可能把别名键紧贴冒号写成 `*name: value`。
/// granit 会将冒号视为别名的一部分。只修正解析器实际报错的位置，
/// 不能替换字符串、注释或块标量中的相同字样。限制整份文档的重试次数。
pub(crate) fn with_alias_keys<T, E>(
    input: &str,
    parse: impl Fn(&str, &mut Option<usize>) -> Result<T, E>,
) -> Result<T, E> {
    let mut text = std::borrow::Cow::Borrowed(input);
    let mut retries = 0;
    loop {
        let mut split = None;
        let result = parse(&text, &mut split);
        let Some(colon) = split else {
            return result;
        };
        if retries == 16 {
            return result;
        }
        text.to_mut().insert(colon, ' ');
        retries += 1;
    }
}

pub(crate) fn alias_key_colon(input: &str, error: &granit_parser::ScanError) -> Option<usize> {
    use granit_parser::ErrorKind::{SimpleKeyExpected, UnknownAnchor};
    if !matches!(error.kind(), SimpleKeyExpected | UnknownAnchor) {
        return None;
    }
    let start = error.marker().byte_offset()?;
    let alias = input.get(start..)?.strip_prefix('*')?;
    let (name, rest) = alias.split_once(':')?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        || rest.starts_with(|ch: char| !ch.is_ascii_whitespace() && !",]}".contains(ch))
    {
        return None;
    }
    Some(start + 1 + name.len())
}

/// Builds the node tree of the first document.
fn parse(input: &str) -> Result<Option<Rc<Node>>, Error> {
    with_alias_keys(input, parse_document)
}

fn parse_document(input: &str, split: &mut Option<usize>) -> Result<Option<Rc<Node>>, Error> {
    enum Frame {
        Sequence {
            items: Vec<Rc<Node>>,
            anchor: usize,
            line: usize,
        },
        Mapping {
            entries: Vec<(Rc<Node>, Rc<Node>)>,
            key: Option<Rc<Node>>,
            anchor: usize,
            line: usize,
        },
    }

    let mut anchors: HashMap<usize, Option<Rc<Node>>> = HashMap::new();
    let mut stack: Vec<Frame> = Vec::new();
    let mut root = None;
    let mut started = false;
    let mut options = granit_parser::Options::default();
    options.set_emit_comments(false);
    for event in Parser::new_from_str_with_options(input, options) {
        let (event, span) = event.map_err(|error| {
            *split = alias_key_colon(input, &error);
            scan_error(input, &error)
        })?;
        let line = span.start.line();
        let node = match event {
            Event::StreamStart | Event::StreamEnd | Event::Comment(..) => continue,
            Event::DocumentStart(_, version) => {
                if let Some(version) = version
                    && (version.major, version.minor) != (1, 1)
                {
                    return Err(Error("yaml: found incompatible YAML document".into()));
                }
                started = true;
                continue;
            }
            Event::DocumentEnd => {
                if started {
                    break;
                }
                continue;
            }
            Event::Scalar(value, style, anchor, tag) => {
                let style = match style {
                    ScalarStyle::Plain => Style::Plain,
                    ScalarStyle::SingleQuoted | ScalarStyle::DoubleQuoted => Style::Quoted,
                    _ => Style::Block,
                };
                let tag = tag.map(|tag| short_tag(&format!("{}{}", tag.handle(), tag.suffix())));
                let node = Rc::new(Node::Scalar {
                    value: value.into_owned(),
                    tag: tag.filter(|tag| tag != "!").unwrap_or_default(),
                    style,
                    line,
                });
                if anchor != 0 {
                    anchors.insert(anchor, Some(node.clone()));
                }
                node
            }
            Event::Alias(anchor) => match anchors.get(&anchor) {
                Some(Some(target)) => Rc::new(Node::Alias {
                    target: target.clone(),
                    anchor,
                    line,
                }),
                Some(None) => Rc::new(Node::Recursive { anchor }),
                None => return Err(Error(format!("yaml: unknown anchor '{anchor}' referenced"))),
            },
            Event::SequenceStart(_, anchor, _) | Event::MappingStart(_, anchor, _) => {
                if stack.len() >= MAX_DEPTH {
                    return Err(Error(format!("yaml: exceeded max depth of {MAX_DEPTH}")));
                }
                if anchor != 0 {
                    anchors.insert(anchor, None);
                }
                stack.push(if matches!(event, Event::SequenceStart(..)) {
                    Frame::Sequence {
                        items: Vec::new(),
                        anchor,
                        line,
                    }
                } else {
                    Frame::Mapping {
                        entries: Vec::new(),
                        key: None,
                        anchor,
                        line,
                    }
                });
                continue;
            }
            Event::SequenceEnd | Event::MappingEnd => {
                let (node, anchor) = match stack.pop() {
                    Some(Frame::Sequence {
                        items,
                        anchor,
                        line,
                    }) => (Rc::new(Node::Sequence { items, line }), anchor),
                    Some(Frame::Mapping {
                        entries,
                        anchor,
                        line,
                        ..
                    }) => (Rc::new(Node::Mapping { entries, line }), anchor),
                    None => return Err(Error("yaml: unbalanced collection".into())),
                };
                if anchor != 0 {
                    anchors.insert(anchor, Some(node.clone()));
                }
                node
            }
            _ => continue,
        };
        match stack.last_mut() {
            None => root = Some(node),
            Some(Frame::Sequence { items, .. }) => items.push(node),
            Some(Frame::Mapping { entries, key, .. }) => match key.take() {
                None => *key = Some(node),
                Some(name) => entries.push((name, node)),
            },
        }
    }
    Ok(root)
}

/// go-yaml's `shortTag`.
fn short_tag(tag: &str) -> String {
    match tag.strip_prefix("tag:yaml.org,2002:") {
        Some(suffix) => format!("!!{suffix}"),
        None => tag.to_owned(),
    }
}

/// go-yaml's `resolve`, returning the resolved tag and value.
fn resolve(tag: &str, value: &str) -> Result<(String, Resolved), String> {
    if !matches!(
        tag,
        "" | "!!str" | "!!bool" | "!!int" | "!!float" | "!!null" | "!!timestamp"
    ) {
        return Ok((tag.to_owned(), Resolved::Str));
    }
    let (rtag, resolved) = resolve_plain(tag, value);
    match tag {
        "" | "!!str" => Ok((rtag.into(), resolved)),
        _ if tag == rtag => Ok((rtag.into(), resolved)),
        "!!float" => match resolved {
            Resolved::Int(number) => Ok((tag.into(), Resolved::Float(number as f64))),
            _ => Err(format!("cannot decode {rtag} `{value}` as a {tag}")),
        },
        _ => Err(format!("cannot decode {rtag} `{value}` as a {tag}")),
    }
}

pub(crate) fn resolve_plain(tag: &str, value: &str) -> (&'static str, Resolved) {
    let hint = match value.as_bytes().first() {
        None => b'N',
        Some(b'+' | b'-') => b'S',
        Some(b'0'..=b'9') => b'D',
        Some(b'y' | b'Y' | b'n' | b'N' | b't' | b'T' | b'f' | b'F' | b'o' | b'O' | b'~') => b'M',
        Some(b'.') => b'.',
        Some(_) => 0,
    };
    if hint == 0 || tag == "!!str" {
        return ("!!str", Resolved::Str);
    }
    match value {
        "true" | "True" | "TRUE" => return ("!!bool", Resolved::Bool(true)),
        "false" | "False" | "FALSE" => return ("!!bool", Resolved::Bool(false)),
        "" | "~" | "null" | "Null" | "NULL" => return ("!!null", Resolved::Null),
        ".nan" | ".NaN" | ".NAN" => return ("!!float", Resolved::Float(f64::NAN)),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => {
            return ("!!float", Resolved::Float(f64::INFINITY));
        }
        "-.inf" | "-.Inf" | "-.INF" => return ("!!float", Resolved::Float(f64::NEG_INFINITY)),
        "<<" => return ("!!merge", Resolved::Str),
        _ => {}
    }
    match hint {
        b'.' => {
            if let Some(number) = go_parse_float(value) {
                return ("!!float", Resolved::Float(number));
            }
        }
        b'D' | b'S' => {
            if (tag.is_empty() || tag == "!!timestamp") && is_timestamp(value) {
                return ("!!timestamp", Resolved::Timestamp);
            }
            let plain = value.replace('_', "");
            if let Some(number) = go_parse_int(&plain) {
                return match i64::try_from(number) {
                    Ok(number) => ("!!int", Resolved::Int(number)),
                    Err(_) => match u64::try_from(number) {
                        Ok(number) => ("!!int", Resolved::Uint(number)),
                        Err(_) => ("!!str", Resolved::Str),
                    },
                };
            }
            if yaml_style_float(&plain)
                && let Some(number) = go_parse_float(&plain)
            {
                return ("!!float", Resolved::Float(number));
            }
        }
        _ => {}
    }
    ("!!str", Resolved::Str)
}

/// Go's `strconv.ParseInt(text, 0, 64)` and `ParseUint`, widened so both ranges fit.
fn go_parse_int(text: &str) -> Option<i128> {
    let (negative, digits) = match text.as_bytes().first()? {
        b'+' => (false, &text[1..]),
        b'-' => (true, &text[1..]),
        _ => (false, text),
    };
    let (radix, body) = if let Some(body) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        (16, body)
    } else if let Some(body) = digits
        .strip_prefix("0o")
        .or_else(|| digits.strip_prefix("0O"))
    {
        (8, body)
    } else if let Some(body) = digits
        .strip_prefix("0b")
        .or_else(|| digits.strip_prefix("0B"))
    {
        (2, body)
    } else if digits.len() > 1 && digits.starts_with('0') {
        (8, &digits[1..])
    } else {
        (10, digits)
    };
    if body.is_empty() || !body.chars().all(|digit| digit.is_digit(radix)) {
        return None;
    }
    let magnitude = i128::from_str_radix(body, radix).ok()?;
    let number = if negative { -magnitude } else { magnitude };
    // ParseInt covers `int64`; ParseUint takes the larger values but no sign.
    let signed = i128::from(i64::MIN)..=i128::from(i64::MAX);
    let unsigned = 0..=i128::from(u64::MAX);
    (signed.contains(&number) || unsigned.contains(&number) && !text.starts_with('+'))
        .then_some(number)
}

/// `^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$`
fn yaml_style_float(text: &str) -> bool {
    let text = text.strip_prefix(['+', '-']).unwrap_or(text);
    let (mantissa, exponent) = match text.find(['e', 'E']) {
        Some(index) => (&text[..index], Some(&text[index + 1..])),
        None => (text, None),
    };
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    let mantissa_ok = match mantissa.split_once('.') {
        Some(("", fraction)) => digits(fraction),
        Some((whole, fraction)) => {
            digits(whole) && fraction.bytes().all(|byte| byte.is_ascii_digit())
        }
        None => digits(mantissa),
    };
    mantissa_ok
        && exponent
            .is_none_or(|exponent| digits(exponent.strip_prefix(['+', '-']).unwrap_or(exponent)))
}

/// Go's `strconv.ParseFloat` for the decimal forms YAML produces; out-of-range values fail.
fn go_parse_float(text: &str) -> Option<f64> {
    if text.contains('_') {
        let digit = |byte: Option<&u8>| byte.is_some_and(u8::is_ascii_digit);
        let bytes = text.as_bytes();
        let separates = (0..bytes.len()).filter(|&at| bytes[at] == b'_').all(|at| {
            digit(at.checked_sub(1).and_then(|at| bytes.get(at))) && digit(bytes.get(at + 1))
        });
        return separates.then(|| go_parse_float(&text.replace('_', "")))?;
    }
    text.parse::<f64>().ok().filter(|number| number.is_finite())
}

/// Whether go-yaml's `parseTimestamp` accepts the text: a four-digit year, then one of
/// `2006-1-2T15:4:5.999999999Z07:00` (also with `t`), `2006-1-2 15:4:5.999999999` or `2006-1-2`.
fn is_timestamp(text: &str) -> bool {
    fn number(text: &mut &str, max_digits: usize) -> Option<u32> {
        let length = text
            .bytes()
            .take(max_digits)
            .take_while(u8::is_ascii_digit)
            .count();
        if length == 0 {
            return None;
        }
        let value = text[..length].parse().ok();
        *text = &text[length..];
        value
    }
    fn literal(text: &mut &str, expected: char) -> bool {
        match text.strip_prefix(expected) {
            Some(rest) => {
                *text = rest;
                true
            }
            None => false,
        }
    }
    fn clock(text: &mut &str) -> bool {
        let valid = number(text, 2).is_some_and(|hour| hour < 24)
            && literal(text, ':')
            && number(text, 2).is_some_and(|minute| minute < 60)
            && literal(text, ':')
            && number(text, 2).is_some_and(|second| second < 60);
        if valid
            && text.starts_with(['.', ','])
            && text[1..].starts_with(|c: char| c.is_ascii_digit())
        {
            *text = text[1..].trim_start_matches(|c: char| c.is_ascii_digit());
        }
        valid
    }

    let bytes = text.as_bytes();
    if bytes.len() < 5 || !bytes[..4].iter().all(u8::is_ascii_digit) || bytes[4] != b'-' {
        return false;
    }
    let mut rest = text;
    let Some(year) = number(&mut rest, 4) else {
        return false;
    };
    if !literal(&mut rest, '-') {
        return false;
    }
    let Some(month) = number(&mut rest, 2).filter(|month| (1..=12).contains(month)) else {
        return false;
    };
    if !literal(&mut rest, '-') {
        return false;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !number(&mut rest, 2).is_some_and(|day| (1..=days).contains(&day)) {
        return false;
    }
    if rest.is_empty() {
        return true;
    }
    if let Some(mut time) = rest.strip_prefix(' ') {
        return clock(&mut time) && time.is_empty();
    }
    let Some(mut time) = rest.strip_prefix(['T', 't']) else {
        return false;
    };
    if !clock(&mut time) {
        return false;
    }
    if time == "Z" {
        return true;
    }
    let Some(mut zone) = time.strip_prefix(['+', '-']) else {
        return false;
    };
    zone.len() == 5
        && number(&mut zone, 2).is_some()
        && literal(&mut zone, ':')
        && number(&mut zone, 2).is_some()
        && zone.is_empty()
}

/// go-yaml's alias accounting, which rejects documents that expand mostly through aliases.
#[derive(Default)]
struct Context {
    decodes: Cell<usize>,
    aliased: Cell<usize>,
    alias_depth: Cell<usize>,
    active: RefCell<Vec<*const Node>>,
    /// Null nodes whose targets keep their values, by address.
    skipped: RefCell<HashSet<usize>>,
}

impl Context {
    fn reset(&self) {
        self.decodes.set(0);
        self.aliased.set(0);
        self.alias_depth.set(0);
        self.active.borrow_mut().clear();
    }

    fn skips(&self, node: &Node) -> bool {
        self.skipped.borrow().contains(&address(node))
    }

    fn count(&self) -> Result<(), Error> {
        self.decodes.set(self.decodes.get() + 1);
        if self.alias_depth.get() > 0 {
            self.aliased.set(self.aliased.get() + 1);
        }
        let (decodes, aliased) = (self.decodes.get(), self.aliased.get());
        let allowed = match decodes {
            0..=400_000 => 0.99,
            4_000_000.. => 0.10,
            _ => 0.99 - 0.89 * ((decodes - 400_000) as f64 / 3_600_000.0),
        };
        if aliased > 100 && decodes > 1000 && aliased as f64 / decodes as f64 > allowed {
            return Err(Error("yaml: document contains excessive aliasing".into()));
        }
        Ok(())
    }
}

/// Undoes the alias bookkeeping of [`Value::enter`] once the node is decoded.
struct Entered<'a> {
    context: &'a Context,
    aliases: usize,
}

impl Drop for Entered<'_> {
    fn drop(&mut self) {
        let mut active = self.context.active.borrow_mut();
        for _ in 0..self.aliases {
            active.pop();
        }
        self.context
            .alias_depth
            .set(self.context.alias_depth.get() - self.aliases);
    }
}

fn address(node: &Node) -> usize {
    node as *const Node as usize
}

/// How a null node decodes.
#[derive(Clone, Copy, PartialEq)]
enum Null {
    /// As the zero value, like a map value.
    Zero,
    /// As a struct field: nil for pointers, slices and maps, otherwise unchanged.
    Field,
    /// As a sequence element: nil for interfaces, pointers, slices and maps, otherwise dropped.
    Element,
}

#[derive(Clone, Copy)]
struct Value<'a> {
    node: &'a Node,
    context: &'a Context,
    null: Null,
}

impl<'a> Value<'a> {
    fn new(node: &'a Node, context: &'a Context) -> Self {
        Self {
            node,
            context,
            null: Null::Zero,
        }
    }

    fn at(&self, node: &'a Node) -> Self {
        Self::new(node, self.context)
    }

    fn nullable(&self, node: &'a Node, null: Null) -> Self {
        Self {
            null,
            ..self.at(node)
        }
    }

    /// The marker error for a null whose scalar or struct target keeps its value.
    fn unchanged(&self) -> Result<(), Error> {
        if self.null != Null::Zero && self.node.is_null() {
            return Err(Error(format!("{UNCHANGED}{}\u{1}", address(self.node))));
        }
        Ok(())
    }

    /// Follows aliases like go-yaml's `alias`, rejecting an anchor that contains itself.
    fn enter(&self) -> Result<(&'a Node, Entered<'a>), Error> {
        self.context.count()?;
        let mut entered = Entered {
            context: self.context,
            aliases: 0,
        };
        let mut node = self.node;
        loop {
            match node {
                Node::Alias { target, anchor, .. } => {
                    let pointer = Rc::as_ptr(target);
                    if self.context.active.borrow().contains(&pointer) {
                        return Err(Error(format!("anchor '{anchor}' value contains itself")));
                    }
                    self.context.active.borrow_mut().push(pointer);
                    self.context
                        .alias_depth
                        .set(self.context.alias_depth.get() + 1);
                    entered.aliases += 1;
                    node = target;
                }
                Node::Recursive { anchor } => {
                    return Err(Error(format!("anchor '{anchor}' value contains itself")));
                }
                _ => return Ok((node, entered)),
            }
        }
    }

    fn mismatch(node: &Node, target: &str) -> Error {
        Error(format!(
            "yaml: unmarshal errors:\n  line {}: cannot unmarshal {} into {target}",
            node.line(),
            node.describe()
        ))
    }

    fn integer(self, target: &str, low: i128, high: i128) -> Result<i128, Error> {
        self.unchanged()?;
        let (node, _entered) = self.enter()?;
        let number = match node.resolved()?.1 {
            Resolved::Null => Some(0),
            Resolved::Int(number) => Some(i128::from(number)),
            Resolved::Uint(number) => Some(i128::from(number)),
            Resolved::Float(number) if number.is_finite() && number >= low as f64 => {
                Some(number.trunc() as i128)
            }
            _ => None,
        };
        number
            .filter(|number| (low..=high).contains(number))
            .ok_or_else(|| Self::mismatch(node, target))
    }
}

/// mihomo 的配置字段多为 Go `int`，`uint32` 与 `uint64` 字段保留原名。
fn go_integer(kind: &'static str) -> &'static str {
    match kind {
        "u32" => "uint32",
        "u64" => "uint64",
        _ => "int",
    }
}

macro_rules! integers {
    ($($method:ident $visit:ident $kind:ty),* $(,)?) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
            let number = self.integer(
                go_integer(stringify!($kind)),
                i128::from(<$kind>::MIN),
                i128::from(<$kind>::MAX),
            )?;
            visitor.$visit(number as $kind)
        }
    )*};
}

impl<'de> de::Deserializer<'de> for Value<'_> {
    type Error = Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        // An interface field keeps its value, while an interface element becomes nil.
        if self.null == Null::Field {
            self.unchanged()?;
        }
        let (node, _entered) = self.enter()?;
        match node {
            Node::Scalar { value, .. } => match node.resolved()?.1 {
                Resolved::Null => visitor.visit_unit(),
                Resolved::Bool(value) => visitor.visit_bool(value),
                Resolved::Int(number) => visitor.visit_i64(number),
                Resolved::Uint(number) => visitor.visit_u64(number),
                Resolved::Float(number) => visitor.visit_f64(number),
                Resolved::Binary(text) => visitor.visit_string(text),
                Resolved::Str => visitor.visit_str(value),
                // An untyped timestamp is a `time.Time` in Go, which string fields reject.
                Resolved::Timestamp => visitor.visit_map(
                    HashMap::from([(TIMESTAMP_KEY, value.as_str())]).into_deserializer(),
                ),
            },
            Node::Sequence { items, .. } => visitor.visit_seq(Items::new(self, items)),
            Node::Mapping { .. } => visitor.visit_map(Entries::new(self.at(node), false)?),
            Node::Alias { .. } | Node::Recursive { .. } => unreachable!("entered aliases"),
        }
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.unchanged()?;
        let (node, _entered) = self.enter()?;
        let value = match (node.resolved()?.1, node) {
            (Resolved::Null, _) => Some(false),
            (Resolved::Bool(value), _) => Some(value),
            (Resolved::Str, Node::Scalar { value, .. }) => match value.as_str() {
                "y" | "Y" | "yes" | "Yes" | "YES" | "on" | "On" | "ON" => Some(true),
                "n" | "N" | "no" | "No" | "NO" | "off" | "Off" | "OFF" => Some(false),
                _ => None,
            },
            _ => None,
        };
        visitor.visit_bool(value.ok_or_else(|| Self::mismatch(node, "bool"))?)
    }

    integers! {
        deserialize_i8 visit_i8 i8,
        deserialize_i16 visit_i16 i16,
        deserialize_i32 visit_i32 i32,
        deserialize_i64 visit_i64 i64,
        deserialize_u8 visit_u8 u8,
        deserialize_u16 visit_u16 u16,
        deserialize_u32 visit_u32 u32,
        deserialize_u64 visit_u64 u64,
    }

    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.deserialize_f64(visitor)
    }

    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.unchanged()?;
        let (node, _entered) = self.enter()?;
        let number = match node.resolved()?.1 {
            Resolved::Null => 0.0,
            Resolved::Int(number) => number as f64,
            Resolved::Uint(number) => number as f64,
            Resolved::Float(number) => number,
            _ => return Err(Self::mismatch(node, "float64")),
        };
        visitor.visit_f64(number)
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.deserialize_str(visitor)
    }

    /// String targets take the source text of any non-null scalar.
    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.unchanged()?;
        let (node, _entered) = self.enter()?;
        let Node::Scalar { value, .. } = node else {
            return Err(Self::mismatch(node, "string"));
        };
        match node.resolved()?.1 {
            Resolved::Null => visitor.visit_str(""),
            Resolved::Binary(text) => visitor.visit_string(text),
            _ => visitor.visit_str(value),
        }
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        if self.node.is_null() {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        if self.node.is_null() {
            visitor.visit_unit()
        } else {
            Err(Self::mismatch(self.node.target(), "unit"))
        }
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.deserialize_unit(visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        let (node, _entered) = self.enter()?;
        match node {
            Node::Sequence { items, .. } => visitor.visit_seq(Items::new(self, items)),
            _ if node.is_null() => visitor.visit_seq(Items::new(self, &[])),
            _ => Err(Self::mismatch(node, "slice")),
        }
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        let (node, _entered) = self.enter()?;
        match node {
            Node::Mapping { .. } => visitor.visit_map(Entries::new(self.at(node), false)?),
            _ if node.is_null() => visitor.visit_map(Entries::empty(self)),
            _ => Err(Self::mismatch(node, "map")),
        }
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.unchanged()?;
        let (node, _entered) = self.enter()?;
        match node {
            Node::Mapping { .. } => visitor.visit_map(Entries::new(self.at(node), true)?),
            _ if node.is_null() => visitor.visit_map(Entries::empty(self)),
            _ => Err(Self::mismatch(node, name)),
        }
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.unchanged()?;
        let (node, _entered) = self.enter()?;
        match node {
            Node::Scalar { value, .. } if !node.is_null() => {
                visitor.visit_enum(value.as_str().into_deserializer())
            }
            Node::Mapping { entries, .. } if entries.len() == 1 => visitor.visit_enum(Variant {
                key: self.at(&entries[0].0),
                value: self.at(&entries[0].1),
            }),
            _ => Err(Self::mismatch(node, name)),
        }
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_unit()
    }
}

struct Items<'a> {
    owner: Value<'a>,
    items: std::slice::Iter<'a, Rc<Node>>,
}

impl<'a> Items<'a> {
    fn new(owner: Value<'a>, items: &'a [Rc<Node>]) -> Self {
        Self {
            owner,
            items: items.iter(),
        }
    }
}

impl<'de> SeqAccess<'de> for Items<'_> {
    type Error = Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Error> {
        let context = self.owner.context;
        let Some(item) = self
            .items
            .find(|item| !(item.is_null() && context.skips(item)))
        else {
            return Ok(None);
        };
        seed.deserialize(self.owner.nullable(item, Null::Element))
            .map(Some)
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.items.len())
    }
}

/// A mapping's entries after go-yaml's duplicate check and merge-key expansion.
struct Entries<'a> {
    owner: Value<'a>,
    entries: std::vec::IntoIter<(&'a Node, &'a Node, bool)>,
    value: Option<(&'a Node, bool)>,
    structure: bool,
}

impl<'a> Entries<'a> {
    fn empty(owner: Value<'a>) -> Self {
        Self {
            owner,
            entries: Vec::new().into_iter(),
            value: None,
            structure: false,
        }
    }

    fn new(mapping: Value<'a>, structure: bool) -> Result<Self, Error> {
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        collect(
            mapping.node,
            structure,
            false,
            &mut seen,
            &mut entries,
            true,
        )?;
        // Null keys are skipped, and so are null struct fields whose targets keep their values.
        let context = mapping.context;
        entries.retain(|(key, value, _)| {
            let skipped = structure && value.is_null() && context.skips(value);
            !key.is_null() && !skipped
        });
        Ok(Self {
            owner: mapping,
            entries: entries.into_iter(),
            value: None,
            structure,
        })
    }
}

/// The text go-yaml uses to tell whether a merged key is already set: the field name for
/// structs and the resolved key for maps.
fn merge_identity(key: &Node, structure: bool) -> String {
    let key = key.target();
    let Node::Scalar { value, .. } = key else {
        return format!("{:p}", key as *const Node);
    };
    if structure {
        return value.clone();
    }
    match key.resolved() {
        Ok((_, Resolved::Int(number))) => format!("i{number}"),
        Ok((_, Resolved::Uint(number))) => format!("i{number}"),
        Ok((_, Resolved::Float(number))) => format!("f{number}"),
        Ok((_, Resolved::Bool(value))) => format!("b{value}"),
        Ok((_, Resolved::Null)) => "n".into(),
        _ => format!("s{value}"),
    }
}

fn collect<'a>(
    node: &'a Node,
    structure: bool,
    aliased: bool,
    seen: &mut HashSet<String>,
    entries: &mut Vec<(&'a Node, &'a Node, bool)>,
    root: bool,
) -> Result<(), Error> {
    let Node::Mapping {
        entries: pairs,
        line,
    } = node
    else {
        return Err(Error(
            "map merge requires map or sequence of maps as the value".into(),
        ));
    };
    for (index, (key, _)) in pairs.iter().enumerate() {
        if let Some((repeated, _)) = pairs[index + 1..]
            .iter()
            .find(|(other, _)| other.identity() == key.identity())
        {
            let name = key.identity().1;
            return Err(Error(format!(
                "yaml: unmarshal errors:\n  line {}: mapping key \"{name}\" already defined at line {}",
                repeated.line(),
                key.line().max(*line)
            )));
        }
    }
    if root && pairs.iter().any(|(key, _)| key.is_merge()) {
        for (key, _) in pairs {
            seen.insert(merge_identity(key, structure));
        }
    }
    let mut merge = None;
    for (key, value) in pairs {
        if key.is_merge() {
            merge = Some(value);
            continue;
        }
        if !root && !seen.insert(merge_identity(key, structure)) {
            continue;
        }
        entries.push((&**key, &**value, aliased));
    }
    let Some(merge) = merge else {
        return Ok(());
    };
    let mut sources = Vec::new();
    match &**merge {
        Node::Sequence { items, .. } => sources.extend(items.iter().map(|item| &**item)),
        other => sources.push(other),
    }
    for source in sources {
        let (target, through_alias) = match source {
            Node::Alias { target, .. } => (&**target, true),
            other => (other, false),
        };
        if !matches!(target, Node::Mapping { .. }) {
            return Err(Error(
                "map merge requires map or sequence of maps as the value".into(),
            ));
        }
        collect(
            target,
            structure,
            aliased || through_alias,
            seen,
            entries,
            false,
        )?;
    }
    Ok(())
}

impl<'de> MapAccess<'de> for Entries<'_> {
    type Error = Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Error> {
        match self.entries.next() {
            Some((key, value, aliased)) => {
                self.value = Some((value, aliased));
                seed.deserialize(self.owner.at(key)).map(Some)
            }
            None => Ok(None),
        }
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Error> {
        let (value, aliased) = self
            .value
            .take()
            .ok_or_else(|| Error("value requested before key".into()))?;
        let context = self.owner.context;
        if aliased {
            context.alias_depth.set(context.alias_depth.get() + 1);
        }
        let null = if self.structure {
            Null::Field
        } else {
            Null::Zero
        };
        let result = seed.deserialize(self.owner.nullable(value, null));
        if aliased {
            context.alias_depth.set(context.alias_depth.get() - 1);
        }
        result
    }
}

struct Variant<'a> {
    key: Value<'a>,
    value: Value<'a>,
}

impl<'de, 'a> EnumAccess<'de> for Variant<'a> {
    type Error = Error;
    type Variant = Value<'a>;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Value<'a>), Error> {
        Ok((seed.deserialize(self.key)?, self.value))
    }
}

impl<'de> VariantAccess<'de> for Value<'_> {
    type Error = Error;

    fn unit_variant(self) -> Result<(), Error> {
        de::Deserialize::deserialize(self)
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, Error> {
        seed.deserialize(self)
    }

    fn tuple_variant<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value, Error> {
        de::Deserializer::deserialize_seq(self, visitor)
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        de::Deserializer::deserialize_struct(self, "", fields, visitor)
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;
    use serde_json::json;

    use super::*;

    #[derive(Debug, Default, Deserialize, PartialEq)]
    #[serde(default, rename_all = "kebab-case")]
    struct Typed {
        flag: bool,
        number: i64,
        port: u16,
        text: String,
        list: Vec<String>,
    }

    fn typed(input: &str) -> Result<Typed, Error> {
        from_str(input)
    }

    fn untyped(input: &str) -> serde_json::Value {
        from_str(input).unwrap()
    }

    #[test]
    fn alias_keys_terminate_at_the_mapping_colon() {
        let cfg = "key: &f flag\nname: &n number\n*f: true\n*n: 42\n";
        assert!(typed(cfg).unwrap().flag);
        assert_eq!(typed(cfg).unwrap().number, 42);
        assert_eq!(
            typed("field: &f flag\n*f : true\n").unwrap(),
            typed("field: &f flag\n*f: true\n").unwrap()
        );
        assert_eq!(
            untyped("k: &x text\nlist: [{*x: value}]\n")["list"][0]["text"],
            "value"
        );
        assert!(typed("field: &f flag\n*f: invalid\n").is_err());
        assert!(typed("field: &f flag\n*missing: 10\n").is_err());
        assert!(typed("field: &f flag\nflag: true\n*f: false\n").is_err());
    }

    #[test]
    fn alias_key_recovery_does_not_touch_scalar_data() {
        for (text, expected) in [
            ("text: '*f: single'", "*f: single"),
            ("text: \"*f: double\"", "*f: double"),
            ("text: |-\n  *f: literal", "*f: literal"),
            ("text: 普通文本", "普通文本"),
        ] {
            let config = format!("key: &f flag\n{text}\n# *f: comment\n*f: true\n");
            let doc = typed(&config).unwrap();
            assert_eq!(doc.text, expected);
            assert!(doc.flag);
        }
    }

    #[test]
    fn scalars_resolve_like_go_yaml() {
        assert_eq!(
            untyped("a: yes\nb: n\nc: TRUE\nd: 017\ne: 0x1F\nf: 1_000\ng: 1.50\nh: ~\ni: '1'"),
            json!({"a": "yes", "b": "n", "c": true, "d": 15, "e": 31, "f": 1000, "g": 1.5,
                "h": null, "i": "1"})
        );
        assert_eq!(
            untyped("a: 2001-12-14"),
            json!({"a": {"!!timestamp": "2001-12-14"}})
        );
        assert_eq!(untyped("a: 2001-13-14"), json!({"a": "2001-13-14"}));
        assert_eq!(untyped("a: !!binary aGk="), json!({"a": "hi"}));
        assert_eq!(untyped("a: !!float 1"), json!({"a": 1.0}));
        assert!(from_str::<serde_json::Value>("a: !!int abc").is_err());
    }

    #[test]
    fn typed_fields_follow_go_yaml() {
        let parsed =
            typed("flag: on\nnumber: 30.9\nport: 0o17\ntext: 1.50\nlist: [1, true]").unwrap();
        assert_eq!(
            parsed,
            Typed {
                flag: true,
                number: 30,
                port: 15,
                text: "1.50".into(),
                list: vec!["1".into(), "true".into()],
            }
        );
        assert!(typed("flag: 1").is_err());
        assert!(typed("number: '30'").is_err());
        assert!(typed("port: 70000").is_err());
        assert_eq!(typed("number: ~\ntext:").unwrap(), Typed::default());
        assert_eq!(typed("list: [a, ~, b]").unwrap().list, ["a", "b"]);

        #[derive(Deserialize)]
        #[serde(default)]
        struct Defaults {
            kept: String,
            cleared: Option<Vec<String>>,
            any: Vec<serde_json::Value>,
        }
        impl Default for Defaults {
            fn default() -> Self {
                Self {
                    kept: "default".into(),
                    cleared: Some(vec!["default".into()]),
                    any: Vec::new(),
                }
            }
        }
        let parsed: Defaults = from_str("kept: ~\ncleared: ~\nany: [1, ~]").unwrap();
        assert_eq!(parsed.kept, "default");
        assert_eq!(parsed.cleared, None);
        assert_eq!(parsed.any, [json!(1), json!(null)]);
    }

    #[test]
    fn documents_keys_and_merges_follow_go_yaml() {
        assert_eq!(typed("text: a\n---\ntext: b").unwrap().text, "a");
        assert!(typed("%YAML 1.2\n---\ntext: a").is_err());
        assert_eq!(typed("%YAML 1.1\n---\ntext: a").unwrap().text, "a");
        assert!(typed("text: a\ntext: b").is_err());
        assert!(typed("text: a\n'text': b").is_err());
        assert_eq!(
            untyped("base: &b {x: 1, y: 2}\nm: {<<: *b, y: 3}")["m"],
            json!({"x": 1, "y": 3})
        );
        assert_eq!(
            untyped("a: &a {x: 1}\nb: &b {x: 2, y: 2}\nm: {<<: [*a, *b]}")["m"],
            json!({"x": 1, "y": 2})
        );
        assert!(from_str::<serde_json::Value>("m: {<<: 1}").is_err());
        assert!(from_str::<serde_json::Value>("a: &x [*x]").is_err());
        assert_eq!(untyped("1: x\n~: y")["1"], "x");
        assert_eq!(typed("").unwrap(), Typed::default());
    }
}
