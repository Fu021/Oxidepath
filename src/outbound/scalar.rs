use serde::Deserialize;

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum Scalar {
    Text(String),
    Integer(i64),
    Unsigned(u64),
    Float(f64),
}

impl Scalar {
    pub(super) fn integer(self) -> Option<i64> {
        match self {
            Self::Integer(value) => Some(value),
            Self::Unsigned(value) => Some(value as i64),
            Self::Float(value) => Some(value as i64),
            Self::Text(value) => parse_integer(&value),
        }
    }

    pub(super) fn unsigned(self) -> Option<u64> {
        match self {
            Self::Integer(value) => Some(value as u64),
            Self::Unsigned(value) => Some(value),
            Self::Float(value) if value < 0.0 => Some(value as i64 as u64),
            Self::Float(value) => Some(value as u64),
            Self::Text(value) if value.starts_with(['+', '-']) => None,
            Self::Text(value) => parse_magnitude(&value),
        }
    }

    pub(super) fn text(self) -> Result<String, std::num::ParseIntError> {
        Ok(match self {
            Self::Text(value) => value,
            Self::Integer(value) => value.to_string(),
            Self::Unsigned(value) => value.to_string(),
            Self::Float(value) => {
                let value = format!("{value:E}");
                match value.split_once('E') {
                    Some((mantissa, exponent)) => {
                        format!("{mantissa}E{:+03}", exponent.parse::<i32>()?)
                    }
                    None => value,
                }
            }
        })
    }
}

fn parse_integer(value: &str) -> Option<i64> {
    let negative = value.starts_with('-');
    let unsigned = value.strip_prefix(['+', '-']).unwrap_or(value);
    let magnitude = i128::from(parse_magnitude(unsigned)?);
    i64::try_from(if negative { -magnitude } else { magnitude }).ok()
}

fn parse_magnitude(unsigned: &str) -> Option<u64> {
    let (radix, digits) = match unsigned.as_bytes() {
        [b'0', b'x' | b'X', ..] => (16, &unsigned[2..]),
        [b'0', b'o' | b'O', ..] => (8, &unsigned[2..]),
        [b'0', b'b' | b'B', ..] => (2, &unsigned[2..]),
        [b'0', ..] if unsigned.len() > 1 => (8, &unsigned[1..]),
        _ => (10, unsigned),
    };
    let digits = if radix != 10 {
        digits.strip_prefix('_').unwrap_or(digits)
    } else {
        digits
    };
    if digits.split('_').any(str::is_empty) || digits.starts_with(['+', '-']) {
        return None;
    }
    u64::from_str_radix(&digits.replace('_', ""), radix).ok()
}
