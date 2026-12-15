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

/// mihomo decodes proxy ports weakly: integers, floats and numeric strings all load. A
/// missing or empty port is an error for most outbounds, see [`require_port`]; the range is
/// only checked when dialing.
pub(super) fn port<'de, D: Deserializer<'de>>(input: D) -> Result<i64, D::Error> {
    match Option::<Scalar>::deserialize(input)? {
        None => Ok(MISSING_PORT),
        Some(value) => value
            .integer()
            .ok_or_else(|| D::Error::custom("invalid port")),
    }
}

const MISSING_PORT: i64 = i64::MIN;

/// Weak port decoding for outbounds that validate a zero port themselves (Mieru, Sudoku).
pub(super) fn port_or_zero<'de, D: Deserializer<'de>>(input: D) -> Result<i64, D::Error> {
    port(input).map(optional_port)
}

pub(super) fn missing_port() -> i64 {
    MISSING_PORT
}

pub(super) fn require_port(port: i64) -> std::io::Result<()> {
    if port == MISSING_PORT {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "missing port",
        ));
    }
    Ok(())
}

/// Ports declared `omitempty` in the reference (Hysteria and Hysteria2) read as zero when
/// missing.
pub(super) fn optional_port(port: i64) -> i64 {
    if port == MISSING_PORT { 0 } else { port }
}

/// Narrows a configured port for dialing. Values outside the socket range dial port 0,
/// which fails like the reference's invalid-port error.
pub(super) fn dial_port(port: i64) -> u16 {
    u16::try_from(port).unwrap_or(0)
}
