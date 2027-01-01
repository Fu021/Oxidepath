//! Pure operators for CLI expressions.
mod codec;
mod merge;
mod pivot;
use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
};

use super::{
    Result,
    node::{Kind, Node, Style},
    numbers,
};

pub(super) fn slice(node: &Node, start: isize, end: Option<isize>) -> Result<Node> {
    let bounds = |len: usize| {
        let offset = |v: isize| {
            if v < 0 {
                len.saturating_add_signed(v)
            } else {
                (v as usize).min(len)
            }
        };
        let start = offset(start);
        start..end.map_or(len, offset).max(start)
    };
    match &node.kind {
        Kind::Seq(values) => Ok(Node::seq(values[bounds(values.len())].to_vec())),
        Kind::Scalar("!!str", value) => {
            let range = bounds(value.chars().count());
            Ok(Node::string(
                value
                    .chars()
                    .skip(range.start)
                    .take(range.len())
                    .collect::<String>(),
            ))
        }
        _ => {
            // yq slices the underlying key/value list for a mapping. Other
            // non-string scalars have no children to return.
            let mut sliced = Vec::new();
            if let Kind::Map(entries) = &node.kind {
                let range = bounds(entries.len() * 2);
                sliced.extend(
                    entries
                        .iter()
                        .flat_map(|(k, v)| [k, v])
                        .skip(range.start)
                        .take(range.len())
                        .cloned(),
                );
            }
            let mut node_slice = Node::seq(sliced);
            node_slice.notes_mut().slice_tag = Some(node.tag());
            Ok(node_slice)
        }
    }
}

fn text(node: &Node) -> Result<&str> {
    node.text()
        .ok_or_else(|| format!("expected a scalar, got {}", node.tag()))
}

pub(super) fn order(left: &Node, right: &Node) -> Ordering {
    if left.is_null() || right.is_null() {
        return right.is_null().cmp(&left.is_null());
    }
    if left.tag() == "!!bool" || right.tag() == "!!bool" {
        return match (left.tag(), right.tag()) {
            ("!!bool", "!!bool") => left.truthy().cmp(&right.truthy()),
            ("!!bool", _) => Ordering::Less,
            _ => Ordering::Greater,
        };
    }
    if let (Some(a), Some(b)) = (left.number(), right.number()) {
        if let (Some(x), Some(y)) = (a.as_i64(), b.as_i64()) {
            return x.cmp(&y);
        }
        if let (Some(x), Some(y)) = (a.as_u64(), b.as_u64()) {
            return x.cmp(&y);
        }
        return a
            .as_f64()
            .partial_cmp(&b.as_f64())
            .unwrap_or(Ordering::Equal);
    }
    left.text().cmp(&right.text())
}

// Sorting also accepts mixed types. Relational expressions and extrema
// only compare pairs of numbers or pairs of strings.
pub(super) fn compare(left: &Node, right: &Node) -> Result<Ordering> {
    if numbers::numeric(left) && numbers::numeric(right) {
        return numbers::compare(left, right);
    }
    if left.tag() == "!!str" && right.tag() == "!!str" {
        return Ok(order(left, right));
    }
    let kind = match left.tag() {
        "!!map" => "maps",
        "!!seq" => "arrays",
        tag => tag,
    };
    Err(format!("{kind} not yet supported for comparison"))
}

fn matches(left: &Node, right: &Node) -> Result<bool> {
    if left.alias().is_some() || right.alias().is_some() {
        return Ok(left.alias() == right.alias());
    }
    match (left.text(), right.text()) {
        (Some(text), Some(pattern)) if pattern.contains('*') => {
            let expression = regex::escape(pattern).replace("\\*", ".*");
            Ok(regex::Regex::new(&format!("(?s)^{expression}$"))
                .map_err(|e| e.to_string())?
                .is_match(text))
        }
        (Some(a), Some(b)) => Ok(a == b || left.is_null() && right.is_null()),
        _ => Ok(left.equal(right)),
    }
}

fn contains(left: &Node, right: &Node) -> bool {
    match (&left.kind, &right.kind) {
        (Kind::Scalar(_, a), Kind::Scalar(_, b)) => a.contains(b),
        (Kind::Seq(a), Kind::Seq(b)) => {
            b.iter().all(|needle| a.iter().any(|v| contains(v, needle)))
        }
        (Kind::Map(a), Kind::Map(b)) => b
            .iter()
            .all(|(k, v)| a.iter().any(|(key, val)| k.equal(key) && contains(val, v))),
        _ => false,
    }
}

pub(super) fn entries(node: &Node) -> Result<Node> {
    let entry = |key: Node, val: &Node| {
        Node::map(vec![
            (Node::string("key"), key),
            (Node::string("value"), val.clone()),
        ])
    };
    match &node.kind {
        Kind::Map(map) => Ok(Node::seq(
            map.iter().map(|(k, v)| entry(k.clone(), v)).collect(),
        )),
        Kind::Seq(seq) => Ok(Node::seq(
            seq.iter()
                .enumerate()
                .map(|(i, v)| entry(Node::int(i), v))
                .collect(),
        )),
        _ if node.is_null() => Ok(Node::seq(Vec::new())),
        _ => Err("to_entries requires a map or sequence".into()),
    }
}

pub(super) fn from_entries(seq: &[Node]) -> Result<Node> {
    let mut items = Vec::with_capacity(seq.len());
    for item in seq {
        let Kind::Map(map) = &item.kind else {
            return Err("expected a key/value pair".into());
        };
        let field = |name| {
            map.iter()
                .find(|(k, _)| k.text() == Some(name))
                .map(|(_, v)| v.clone())
                .ok_or("missing key/value field")
        };
        items.push((field("key")?, field("value")?));
    }
    Ok(Node::map(items))
}

pub(super) fn binary(
    op: &str,
    left: &Node,
    right: &Node,
    paths: impl FnOnce() -> [String; 2],
) -> Result<Node> {
    match op {
        "==" | "!=" => return Ok(Node::bool(matches(left, right)? == (op == "=="))),
        "and" => return Ok(Node::bool(left.truthy() && right.truthy())),
        "or" => return Ok(Node::bool(left.truthy() || right.truthy())),
        "<" | "<=" | ">" | ">=" => {
            if left.is_null() || right.is_null() {
                return Ok(Node::bool(
                    left.is_null() && right.is_null() && op.ends_with('='),
                ));
            }
            let ordering = compare(left, right)?;
            return Ok(Node::bool(match op {
                "<" => ordering.is_lt(),
                "<=" => ordering.is_le(),
                ">" => ordering.is_gt(),
                _ => ordering.is_ge(),
            }));
        }
        "+" | "-" if left.is_null() => return Ok(right.clone()),
        "+" if right.is_null() && matches!(left.tag(), "!!str" | "!!seq") => {
            return Ok(left.clone());
        }
        _ => {}
    }
    if numbers::numeric(left) && numbers::numeric(right) {
        return numbers::calculate(if op.starts_with('*') { "*" } else { op }, left, right);
    }
    if op.starts_with('*') {
        return match (&left.kind, &right.kind) {
            (Kind::Scalar("!!str", value), Kind::Scalar("!!int", _)) => {
                numbers::repeat(value, right)
            }
            (Kind::Scalar("!!int", _), Kind::Scalar("!!str", value)) => {
                numbers::repeat(value, left)
            }
            _ => merge::product(op, left, right, paths),
        };
    }
    match (op, &left.kind, &right.kind) {
        ("+", Kind::Map(_), Kind::Map(items)) => {
            let mut result = left.clone();
            if let Kind::Map(entries) = &mut result.kind {
                for (key, value) in items {
                    if let Some((_, old)) = entries.iter_mut().find(|(k, _)| k.equal(key)) {
                        old.replace(value.clone());
                    } else {
                        entries.push((key.clone(), value.clone()));
                    }
                }
            }
            return Ok(result);
        }
        ("+" | "-", Kind::Seq(_), Kind::Seq(items)) => {
            let mut result = left.clone();
            if op == "+" && left.length() == 0 && !items.is_empty() {
                result.style = Style::Plain;
            }
            if let Kind::Seq(list) = &mut result.kind {
                if op == "+" {
                    if list.len().saturating_add(items.len()) > super::MAX_ITEMS {
                        return Err("sequence result is too large".into());
                    }
                    list.extend(items.iter().cloned());
                } else {
                    list.retain(|v| !items.iter().any(|w| v.equal(w)));
                }
            }
            return Ok(result);
        }
        ("+", Kind::Seq(items), _) => {
            if items.len() >= super::MAX_ITEMS {
                return Err("sequence result is too large".into());
            }
            let mut result = left.clone();
            if items.is_empty() {
                result.style = Style::Plain;
            }
            if let Kind::Seq(values) = &mut result.kind {
                values.push(right.clone());
            }
            return Ok(result);
        }
        ("+", Kind::Scalar("!!str", a), Kind::Scalar(_, b))
        | ("+", Kind::Scalar(_, a), Kind::Scalar("!!str", b)) => {
            if a.len().saturating_add(b.len()) > super::MAX_BYTES {
                return Err("string result is too large".into());
            }
            return Ok(Node::string(format!("{a}{b}")));
        }
        _ => {}
    }
    let a = left.tag();
    let b = right.tag();
    match op {
        "-" if a == "!!map" => Err("maps not yet supported for subtraction".into()),
        "-" if a == "!!str" => Err("strings cannot be subtracted".into()),
        "-" if a == "!!seq" || matches!(b, "!!map" | "!!seq") => {
            let [_, path] = paths();
            Err(format!("{b} ({path}) cannot be subtracted from {a}"))
        }
        "+" | "-" => Err(format!("{a} cannot be added to {b}")),
        "/" | "%" => {
            let action = if op == "/" { "be divided" } else { "modulo" };
            if matches!(a, "!!map" | "!!seq" | "!!null") {
                let [l, r] = paths();
                Err(format!("{a} ({l}) cannot {action} by {b} ({r})"))
            } else {
                Err(format!("{a} cannot {action} by {b}"))
            }
        }
        _ => Err(format!("cannot apply {op} to {a} and {b}")),
    }
}

fn select_keys(node: &Node, selection: &Node, omit: bool) -> Result<Node> {
    let keys = match &selection.kind {
        Kind::Seq(keys) => keys.as_slice(),
        _ => &[],
    };
    let mut result = node.clone();
    match &mut result.kind {
        Kind::Map(map) => {
            if omit {
                let skip = keys.iter().filter_map(|k| k.text()).collect::<HashSet<_>>();
                map.retain(|(key, _)| key.text().is_none_or(|k| !skip.contains(k)));
            } else {
                let entries = map
                    .iter()
                    .filter_map(|pair| Some((pair.0.text()?, pair)))
                    .collect::<HashMap<_, _>>();
                *map = keys
                    .iter()
                    .filter_map(|key| Some((*entries.get(key.text()?)?).clone()))
                    .collect();
            }
        }
        Kind::Seq(items) => {
            let indexes = keys
                .iter()
                .filter_map(|key| key.text()?.parse::<usize>().ok());
            if omit {
                let skip = indexes.collect::<HashSet<_>>();
                *items = items
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| !skip.contains(index))
                    .map(|(_, item)| item.clone())
                    .collect();
            } else {
                *items = indexes
                    .filter_map(|index| items.get(index).cloned())
                    .collect();
            }
        }
        _ => {
            return Err(format!(
                "cannot {} indices from type {} ({})",
                if omit { "omit" } else { "pick" },
                node.tag(),
                text(node)?
            ));
        }
    }
    Ok(result)
}

fn flatten(node: &Node, limit: usize) -> Result<Node> {
    let Kind::Seq(children) = &node.kind else {
        return Err("only arrays are supported for flatten".into());
    };
    let mut stack = vec![children.iter()];
    let mut values = Vec::new();
    while let Some(items) = stack.last_mut() {
        match items.next() {
            None => {
                stack.pop();
            }
            Some(item) => {
                if let Kind::Seq(nested) = &item.kind
                    && stack.len() <= limit
                {
                    stack.push(nested.iter());
                } else {
                    if values.len() >= super::MAX_ITEMS {
                        return Err("too many matching nodes".into());
                    }
                    values.push(item.clone());
                }
            }
        }
    }
    let mut result = node.clone();
    result.kind = Kind::Seq(values);
    Ok(result)
}

pub(super) fn function(name: &str, node: &Node, args: &[Node]) -> Result<Node> {
    Ok(match (name, args) {
        ("pick" | "omit", [selection]) => select_keys(node, selection, name == "omit")?,
        ("flatten", []) => flatten(node, usize::MAX)?,
        ("flatten", [max]) => flatten(
            node,
            text(max)?
                .parse()
                .map_err(|_| "bad expression, please check expression syntax")?,
        )?,
        ("startswith" | "endswith", [part]) => {
            if node.tag() != "!!str" {
                return Err(format!(
                    "cannot use {name} on {}, can only operate on strings",
                    node.tag()
                ));
            }
            let (value, part) = (text(node)?, text(part)?);
            Node::bool(if name == "startswith" {
                value.starts_with(part)
            } else {
                value.ends_with(part)
            })
        }
        ("pivot", []) => pivot::transpose(node)?,
        ("@uri" | "@base64" | "@base64url" | "@sh", []) => codec::encode(name, node)?,
        ("@base64d" | "@base64urld", []) => codec::base64_text(node, name == "@base64urld")?,
        ("@urid", []) => {
            let value = text(node)?.replace('+', " ");
            for (i, _) in value.match_indices('%') {
                if !value
                    .as_bytes()
                    .get(i + 1..i + 3)
                    .is_some_and(|s| s.iter().all(u8::is_ascii_hexdigit))
                {
                    return Err("invalid URL escape".into());
                }
            }
            Node::string(percent_encoding::percent_decode_str(&value).decode_utf8_lossy())
        }
        ("to_entries", []) => entries(node)?,
        ("from_entries", []) => {
            let Kind::Seq(items) = &node.kind else {
                return Err("expected a sequence of entries".into());
            };
            from_entries(items)?
        }
        ("to_string" | "tostring", []) => Node::string(text(node)?),
        ("to_number" | "tonumber", []) => {
            let n = Node::plain(text(node)?.into());
            if n.number().is_none() {
                return Err("cannot convert value to number".into());
            }
            n
        }
        ("length", []) if node.alias().is_some() => Node::int(0),
        ("type" | "tag", []) if node.alias().is_some() => Node::string(""),
        ("kind", []) if node.alias().is_some() => Node::string("alias"),
        ("has", [_]) if node.alias().is_some() => Node::bool(false),
        ("keys", []) if node.alias().is_some() => {
            return Err("cannot get keys of , keys only works for maps and arrays".into());
        }
        ("length", []) => Node::int(node.length()),
        ("type" | "tag", []) => Node::string(node.reported_tag()),
        ("kind", []) => Node::string(match node.kind {
            Kind::Map(_) => "map",
            Kind::Seq(_) => "seq",
            _ => "scalar",
        }),
        ("not", []) => Node::bool(!node.truthy()),
        ("keys", []) => match &node.kind {
            Kind::Map(entries) => Node::seq(entries.iter().map(|(key, _)| key.clone()).collect()),
            Kind::Seq(items) => Node::seq((0..items.len()).map(Node::int).collect()),
            _ => {
                return Err(format!(
                    "cannot get keys of {}, keys only works for maps and arrays",
                    node.tag()
                ));
            }
        },
        ("has", [key]) => Node::bool(match &node.kind {
            Kind::Map(entries) => entries.iter().any(|(k, _)| k.text() == key.text()),
            Kind::Seq(items) => text(key)?.parse::<usize>().is_ok_and(|n| n < items.len()),
            _ => false,
        }),
        ("contains", [value]) => Node::bool(contains(node, value)),
        ("sub", [pattern, replacement]) => {
            let regex = regex::Regex::new(text(pattern)?).map_err(|e| e.to_string())?;
            Node::string(
                regex
                    .replace_all(text(node)?, text(replacement)?)
                    .into_owned(),
            )
        }
        ("split", [separator]) => {
            let value = text(node)?;
            let separator = text(separator)?;
            let values = if value.is_empty() {
                Vec::new()
            } else if separator.is_empty() {
                if value.chars().count() > super::MAX_ITEMS {
                    return Err("sequence result is too large".into());
                }
                value
                    .chars()
                    .map(|ch| Node::string(ch.to_string()))
                    .collect()
            } else {
                if value.matches(separator).count() >= super::MAX_ITEMS {
                    return Err("sequence result is too large".into());
                }
                value.split(separator).map(Node::string).collect()
            };
            Node::seq(values)
        }
        ("join", [separator]) => {
            let Kind::Seq(seq) = &node.kind else {
                return Err(format!(
                    "cannot join with {}, can only join arrays of scalars",
                    node.tag()
                ));
            };
            Node::string(
                seq.iter()
                    .map(text)
                    .collect::<Result<Vec<_>>>()?
                    .join(text(separator)?),
            )
        }
        ("upcase" | "downcase", []) if node.tag() != "!!str" => {
            return Err(format!(
                "cannot change case with {}, can only operate on strings. ",
                node.tag()
            ));
        }
        ("upcase", []) => Node::string(text(node)?.to_uppercase()),
        ("downcase", []) => Node::string(text(node)?.to_lowercase()),
        ("trim", []) => Node::string(text(node)?.trim()),
        ("sort" | "reverse" | "unique", []) => {
            let mut node = node.clone();
            let Kind::Seq(items) = &mut node.kind else {
                return Err(format!("only arrays are supported for {name}"));
            };
            match name {
                "sort" => items.sort_by(order),
                "reverse" => items.reverse(),
                _ => {
                    let mut unique = Vec::new();
                    for item in items.drain(..) {
                        if !unique.iter().any(|old| item.equal(old)) {
                            unique.push(item);
                        }
                    }
                    *items = unique;
                }
            }
            node
        }
        _ => {
            return Err(format!(
                "unsupported expression {name:?} or invalid argument count"
            ));
        }
    })
}
