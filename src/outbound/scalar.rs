use serde::{Deserialize, Deserializer, de::Error as _};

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

// A present null selects the field's zero value. Omitting a required key
// still fails during deserialization.
pub(super) fn text<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    Option::<Scalar>::deserialize(input)?
        .map(Scalar::text)
        .transpose()
        .map(Option::unwrap_or_default)
        .map_err(D::Error::custom)
}

pub(super) fn flag<'de, D: Deserializer<'de>>(input: D) -> Result<bool, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Flag {
        Bool(bool),
        Integer(i64),
        Unsigned(u64),
    }

    Ok(match Option::<Flag>::deserialize(input)? {
        Some(Flag::Bool(value)) => value,
        Some(Flag::Integer(value)) => value != 0,
        Some(Flag::Unsigned(value)) => value != 0,
        None => false,
    })
}

pub(super) fn default_on_null<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(input).map(Option::unwrap_or_default)
}

pub(super) fn strings<'de, D: Deserializer<'de>>(input: D) -> Result<Vec<String>, D::Error> {
    let values: Vec<Option<Scalar>> = default_on_null(input)?;
    values
        .into_iter()
        .map(|v| {
            v.map(Scalar::text)
                .transpose()
                .map(Option::unwrap_or_default)
                .map_err(D::Error::custom)
        })
        .collect()
}
