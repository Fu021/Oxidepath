//! Arithmetic uses the original scalar spelling. In particular, 0644 is
//! decimal here even though the configuration loader accepts legacy octal.
use std::{borrow::Cow, cmp::Ordering};

use super::{
    MAX_BYTES, Result,
    node::{Kind, Node},
};

pub(super) fn numeric(node: &Node) -> bool {
    matches!(node.kind, Kind::Scalar("!!int" | "!!float", _))
}

fn without_separators(text: &str) -> Cow<'_, str> {
    if text.contains('_') {
        Cow::Owned(text.replace('_', ""))
    } else {
        Cow::Borrowed(text)
    }
}

pub(super) fn integer(node: &Node) -> Result<(i64, u32)> {
    parse_integer(node.text().ok_or("expected integer")?)
}

fn parse_integer(text: &str) -> Result<(i64, u32)> {
    let digits = without_separators(text);
    let unsigned = digits.strip_prefix('-').unwrap_or(&digits);
    let (radix, body) = if let Some(hex) = unsigned
        .strip_prefix("0x")
        .or_else(|| unsigned.strip_prefix("0X"))
    {
        (16, hex)
    } else if let Some(octal) = unsigned.strip_prefix("0o") {
        (8, octal)
    } else {
        (10, digits.as_ref())
    };
    let signed;
    let body = if radix != 10 && digits.starts_with('-') {
        signed = format!("-{body}");
        &signed
    } else {
        body
    };
    let value = i64::from_str_radix(body, radix).map_err(|error| {
        use std::num::IntErrorKind;
        let reason = match error.kind() {
            IntErrorKind::PosOverflow | IntErrorKind::NegOverflow => "value out of range",
            _ => "invalid syntax",
        };
        format!("strconv.ParseInt: parsing {text:?}: {reason}")
    })?;
    Ok((value, radix))
}

pub(super) fn decimal(node: &Node) -> Result<f64> {
    let text = node.text().ok_or("expected number")?;
    without_separators(text)
        .parse()
        .map_err(|_| format!("strconv.ParseFloat: parsing {text:?}: invalid syntax"))
}

// The string converter tries a decimal or prefixed integer before a
// float. The YAML resolver uses different rules for e.g. "00090" and
// "0b101". Already typed scalars keep their original type.
pub(super) fn from_text(text: &str) -> Result<Node> {
    if parse_integer(text).is_ok() {
        return Ok(Node::int(text));
    }
    if without_separators(text)
        .parse::<f64>()
        .is_ok_and(f64::is_finite)
    {
        return Ok(Node::scalar("!!float", text));
    }
    Err("cannot convert value to number".into())
}

fn format_integer(value: i64, radix: u32) -> Node {
    let sign = if value < 0 { "-" } else { "" };
    let magnitude = value.unsigned_abs();
    match radix {
        16 => Node::int(format!("0x{sign}{magnitude:X}")),
        8 => Node::int(format!("0o{sign}{magnitude:o}")),
        _ => Node::int(value),
    }
}

pub(super) fn calculate(op: &str, left: &Node, right: &Node) -> Result<Node> {
    if op != "/" && left.tag() == "!!int" && right.tag() == "!!int" {
        let (a, radix) = integer(left)?;
        let (b, _) = integer(right)?;
        let value = match op {
            "+" => a.checked_add(b),
            "-" => a.checked_sub(b),
            "*" => a.checked_mul(b),
            "%" => a.checked_rem(b),
            _ => None,
        }
        .ok_or("invalid integer operation")?;
        return Ok(format_integer(value, radix));
    }
    let (a, b) = (decimal(left)?, decimal(right)?);
    let value = match op {
        "+" => a + b,
        "-" => a - b,
        "*" => a * b,
        "/" => a / b,
        "%" => a % b,
        _ => return Err("invalid number operation".into()),
    };
    Ok(Node::scalar(
        "!!float",
        crate::go_number::format_float(value),
    ))
}

pub(super) fn compare(left: &Node, right: &Node) -> Result<Ordering> {
    if left.tag() == "!!int" && right.tag() == "!!int" {
        return Ok(integer(left)?.0.cmp(&integer(right)?.0));
    }
    decimal(left)?
        .partial_cmp(&decimal(right)?)
        .ok_or_else(|| "unordered numbers".into())
}

pub(super) fn repeat(value: &str, count: &Node) -> Result<Node> {
    let count = usize::try_from(integer(count)?.0).map_err(|_| "negative repeat count")?;
    if value.is_empty() {
        return Ok(Node::string(""));
    }
    if count > MAX_BYTES / value.len() {
        return Err("string result is too large".into());
    }
    Ok(Node::string(value.repeat(count)))
}
