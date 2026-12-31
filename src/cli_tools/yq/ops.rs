//! Pure operators for CLI expressions.
use base64::{Engine, engine::general_purpose::STANDARD};
use std::cmp::Ordering;

use super::{
    Result,
    node::{Kind, Node},
};

fn text(node: &Node) -> Result<&str> {
    node.text()
        .ok_or_else(|| format!("expected a scalar, got {}", node.tag()))
}

pub(super) fn order(left: &Node, right: &Node) -> Ordering {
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

fn matches(left: &Node, right: &Node) -> Result<bool> {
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

fn combine(left: &Node, right: &Node, op: &str) -> Result<Node> {
    let mut result = left.clone();
    if op != "+" {
        result.style = right.style;
        if result.notes.is_none() {
            result.notes = right.notes.clone();
        }
    }
    if let (Kind::Map(a), Kind::Map(b)) = (&mut result.kind, &right.kind) {
        for (key, value) in b {
            if let Some((_, old)) = a.iter_mut().find(|(k, _)| k.equal(key)) {
                if op != "+"
                    && matches!(old.kind, Kind::Map(_))
                    && matches!(value.kind, Kind::Map(_))
                {
                    *old = combine(old, value, op)?;
                } else if op == "*+"
                    && matches!(old.kind, Kind::Seq(_))
                    && matches!(value.kind, Kind::Seq(_))
                {
                    *old = binary("+", old, value)?;
                } else if op != "*n" {
                    old.replace(value.clone());
                }
            } else if op != "*?" {
                a.push((key.clone(), value.clone()));
            }
        }
    }
    Ok(result)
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

pub(super) fn binary(op: &str, left: &Node, right: &Node) -> Result<Node> {
    match op {
        "==" | "!=" => return Ok(Node::bool(matches(left, right)? == (op == "=="))),
        "and" => return Ok(Node::bool(left.truthy() && right.truthy())),
        "or" => return Ok(Node::bool(left.truthy() || right.truthy())),
        "<" => return Ok(Node::bool(order(left, right).is_lt())),
        "<=" => return Ok(Node::bool(order(left, right).is_le())),
        ">" => return Ok(Node::bool(order(left, right).is_gt())),
        ">=" => return Ok(Node::bool(order(left, right).is_ge())),
        "+" | "*" if left.is_null() => return Ok(right.clone()),
        "+" | "*" if right.is_null() => return Ok(left.clone()),
        _ => {}
    }
    match (op, &left.kind, &right.kind) {
        ("+" | "*" | "*+" | "*?" | "*n", Kind::Map(_), Kind::Map(_)) => {
            return combine(left, right, op);
        }
        ("*+", Kind::Seq(_), Kind::Seq(_)) => return binary("+", left, right),
        ("*", Kind::Seq(_), Kind::Seq(_)) => return Ok(right.clone()),
        ("+" | "-", Kind::Seq(_), Kind::Seq(items)) => {
            let mut result = left.clone();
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
        ("+", Kind::Scalar("!!str", a), Kind::Scalar(_, b)) => {
            if a.len().saturating_add(b.len()) > super::MAX_BYTES {
                return Err("string result is too large".into());
            }
            return Ok(Node::string(format!("{a}{b}")));
        }
        _ => {}
    }
    if let (Some(a), Some(b)) = (left.number(), right.number()) {
        if op != "/"
            && let (Some(a), Some(b)) = (a.as_i64(), b.as_i64())
        {
            let n = match op {
                "+" => a.checked_add(b),
                "-" => a.checked_sub(b),
                "*" => a.checked_mul(b),
                "%" => a.checked_rem(b),
                _ => None,
            }
            .ok_or("invalid integer operation")?;
            return Ok(Node::int(n));
        }
        if let (Some(a), Some(b)) = (a.as_f64(), b.as_f64()) {
            let number = match op {
                "+" => a + b,
                "-" => a - b,
                "*" => a * b,
                "/" => a / b,
                "%" => a % b,
                _ => return Err("invalid number operation".into()),
            };
            if number.is_finite() {
                return Ok(Node::scalar("!!float", number.to_string()));
            }
        }
    }
    Err(format!(
        "cannot apply {op} to {} and {}",
        left.tag(),
        right.tag()
    ))
}

pub(super) fn function(name: &str, node: &Node, args: &[Node]) -> Result<Node> {
    Ok(match (name, args) {
        ("to_entries", []) => entries(node)?,
        ("from_entries", []) => {
            let Kind::Seq(items) = &node.kind else {
                return Err("expected a sequence of entries".into());
            };
            from_entries(items)?
        }
        ("to_string", []) => Node::string(text(node)?),
        ("to_number", []) => {
            let n = Node::plain(text(node)?.into());
            if n.number().is_none() {
                return Err("cannot convert value to number".into());
            }
            n
        }
        ("length", []) => Node::int(node.length()),
        ("type" | "tag", []) => Node::string(node.tag()),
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
        ("test", [pattern]) => Node::bool(
            regex::Regex::new(text(pattern)?)
                .map_err(|e| e.to_string())?
                .is_match(text(node)?),
        ),
        ("sub", [pattern, replacement]) => {
            let regex = regex::Regex::new(text(pattern)?).map_err(|e| e.to_string())?;
            Node::string(
                regex
                    .replace_all(text(node)?, text(replacement)?)
                    .into_owned(),
            )
        }
        ("split", [separator]) => Node::seq(
            text(node)?
                .split(text(separator)?)
                .map(Node::string)
                .collect(),
        ),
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
        ("upcase", []) => Node::string(text(node)?.to_uppercase()),
        ("downcase", []) => Node::string(text(node)?.to_lowercase()),
        ("@base64", []) => Node::string(STANDARD.encode(text(node)?)),
        ("@base64d", []) => {
            let bytes = crate::go_base64::STD
                .decode(text(node)?)
                .map_err(|e| e.to_string())?;
            Node::string(String::from_utf8(bytes).map_err(|e| e.to_string())?)
        }
        ("@json", []) => Node::string(super::output::json(node, 0)?),
        ("trim", []) => Node::string(text(node)?.trim()),
        ("sort" | "reverse" | "unique", []) => {
            let mut node = node.clone();
            let Kind::Seq(items) = &mut node.kind else {
                return Err(format!("{name} requires a sequence"));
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
