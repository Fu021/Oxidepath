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
    let text = node.text().ok_or("expected integer")?;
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

fn format_integer(value: i64, radix: u32) -> Node {
    let sign = if value < 0 { "-" } else { "" };
    let magnitude = value.unsigned_abs();
    match radix {
        16 => Node::int(format!("0x{sign}{magnitude:X}")),
        8 => Node::int(format!("0o{sign}{magnitude:o}")),
        _ => Node::int(value),
    }
}

fn format_float(value: f64) -> String {
    if value.is_nan() {
        return "NaN".to_owned();
    }
    if value.is_infinite() {
        return if value.is_sign_positive() {
            "+Inf"
        } else {
            "-Inf"
        }
        .to_owned();
    }
    // The shortest form of Go's 'g' switches to scientific notation at
    // exponents below -4 or at least 6, with at least two exponent digits.
    if value == 0.0 || (1e-4..1e6).contains(&value.abs()) {
        return value.to_string();
    }
    let scientific = format!("{value:e}");
    let (coefficient, exponent) = scientific.split_once('e').unwrap();
    let exponent = exponent.parse::<i32>().unwrap();
    format!("{coefficient}e{exponent:+03}")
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
    Ok(Node::scalar("!!float", format_float(value)))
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
